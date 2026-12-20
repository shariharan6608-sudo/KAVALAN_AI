"""Agent 2: OSINT & Entity Correlation Agent.

Cross-correlates extracted IoCs against:
1. Local Threat Intelligence & NCRP-style mule registry
2. All existing cybercrime cases in SQLite to uncover hidden cross-district
   organized cybercrime syndicates.
"""

from __future__ import annotations

from typing import Any

from core.db import get_conn


def run_osint_correlation(case_id: str, entities: list[dict[str, Any]]) -> dict[str, Any]:
    conn = get_conn()
    try:
        intel_hits: list[dict[str, Any]] = []
        cross_case_hits: list[dict[str, Any]] = []
        clusters_detected: set[str] = set()
        enriched_entities: list[dict[str, Any]] = []

        for ent in entities:
            etype = ent["entity_type"]
            norm = ent["normalized_value"]
            risk = ent["risk_score"]
            meta: dict[str, Any] = {}

            ti = conn.execute(
                "SELECT * FROM threat_intel WHERE entity_type = ? AND normalized_value = ?",
                (etype, norm),
            ).fetchone()
            if ti:
                risk = max(risk, int(ti["risk_score"]))
                meta["threat_intel"] = {
                    "label": ti["label"],
                    "syndicate_cluster": ti["syndicate_cluster"],
                    "source": ti["source"],
                    "notes": ti["notes"],
                }
                if ti["syndicate_cluster"]:
                    clusters_detected.add(ti["syndicate_cluster"])
                intel_hits.append(
                    {
                        "entity_type": etype,
                        "value": ent["value"],
                        "label": ti["label"],
                        "syndicate_cluster": ti["syndicate_cluster"],
                        "source": ti["source"],
                        "risk_score": risk,
                    }
                )

            others = conn.execute(
                """
                SELECT e.case_id, c.title, c.district, c.crime_type, c.loss_amount
                FROM entities e
                JOIN cases c ON c.id = e.case_id
                WHERE e.entity_type = ? AND e.normalized_value = ? AND e.case_id != ?
                """,
                (etype, norm, case_id),
            ).fetchall()
            if others:
                linked = [dict(o) for o in others]
                meta["cross_case_matches"] = linked
                risk = min(99, max(risk, 86) + min(10, len(linked) * 4))
                cross_case_hits.append(
                    {
                        "entity_type": etype,
                        "value": ent["value"],
                        "linked_cases": linked,
                    }
                )

            enriched_entities.append({**ent, "risk_score": risk, "metadata": meta})

        syndicate_alert = bool(intel_hits or cross_case_hits)
        linked_case_ids = sorted(
            {lc["case_id"] for hit in cross_case_hits for lc in hit["linked_cases"]}
        )

        if cross_case_hits and intel_hits:
            thought = (
                f"SYNDICATE MATCH CONFIRMED: {len(intel_hits)} Threat-Intel hit(s) and "
                f"{len(cross_case_hits)} cross-case IoC pivot(s) linking {case_id} with "
                f"{', '.join(linked_case_ids)}. Clusters: {', '.join(sorted(clusters_detected)) or 'Unnamed Hub'}."
            )
        elif cross_case_hits:
            thought = (
                f"Cross-case correlation discovered {len(cross_case_hits)} shared IoC(s) linking "
                f"{case_id} with {', '.join(linked_case_ids)}. Recommend joint investigation."
            )
        elif intel_hits:
            thought = (
                f"Matched {len(intel_hits)} entity/entities against Cyber Crime Wing Threat Intel DB "
                f"({', '.join(sorted(clusters_detected)) or 'known hostile indicator'})."
            )
        else:
            thought = (
                f"Correlated {len(entities)} IoCs against Threat Intel & cross-case graph. "
                "No prior overlaps yet — indexed for future syndicate detection."
            )

        return {
            "agent": "OSINT & Correlation Agent",
            "entities": enriched_entities,
            "intel_hits": intel_hits,
            "cross_case_hits": cross_case_hits,
            "linked_case_ids": linked_case_ids,
            "clusters_detected": sorted(clusters_detected),
            "syndicate_alert": syndicate_alert,
            "confidence": 0.96 if syndicate_alert else 0.84,
            "thought": thought,
        }
    finally:
        conn.close()
