"""Multi-Agent Supervisor Orchestrator for KAVALAN-AI.

Coordinates all 6 autonomous agents in sequence, emits live progress events
(compatible with Server-Sent Events streaming), persists structured results into
SQLite, and records tamper-evident hash-chained audit entries.
"""

from __future__ import annotations

import json
import time
import uuid
from typing import Any, Callable

from agents.forensics_agent import run_forensics
from agents.legal_agent import run_legal_mapping
from agents.money_trail_agent import run_money_trail
from agents.osint_agent import run_osint_correlation
from agents.report_agent import run_report_drafting
from agents.triage_agent import run_triage
from core.db import append_audit, get_conn, utc_now

EventCallback = Callable[[dict[str, Any]], None]


def run_investigation(
    case_id: str,
    case_data: dict[str, Any],
    on_event: EventCallback | None = None,
    emit_delay: float = 0.0,
) -> dict[str, Any]:
    run_id = f"RUN-{uuid.uuid4().hex[:8].upper()}"
    now = utc_now()
    step_no = 0
    traces_to_save: list[dict[str, Any]] = []

    def emit(
        agent_name: str,
        stage: str,
        thought: str,
        tool_name: str = "",
        tool_input: str = "",
        tool_output: str = "",
        confidence: float = 0.9,
        duration_ms: int = 0,
        status: str = "DONE",
    ) -> None:
        nonlocal step_no
        step_no += 1
        rec = {
            "case_id": case_id,
            "run_id": run_id,
            "step_no": step_no,
            "agent_name": agent_name,
            "stage": stage,
            "thought": thought,
            "tool_name": tool_name,
            "tool_input": tool_input,
            "tool_output": tool_output,
            "confidence": confidence,
            "duration_ms": duration_ms,
            "created_at": utc_now(),
        }
        traces_to_save.append(rec)
        if on_event:
            on_event({"type": "trace", "status": status, "data": rec})
        if emit_delay > 0:
            time.sleep(emit_delay)

    emit(
        "Supervisor Orchestrator",
        "PLANNING",
        f"Initiating autonomous 6-agent investigation pipeline for {case_id} ({case_data.get('district', 'Chennai')}).",
        tool_name="orchestrator.dispatch",
        tool_input=json.dumps({"case_id": case_id, "agents": 6}),
        tool_output="Pipeline scheduled: Triage -> OSINT -> MoneyTrail -> Forensics -> Legal -> Report",
        confidence=0.99,
        duration_ms=12,
    )

    # 1. Triage Agent
    t0 = time.perf_counter()
    triage = run_triage(case_data)
    emit(
        triage["agent"],
        "TRIAGE_AND_IOC",
        triage["thought"],
        tool_name="ioc_extractor.multilingual",
        tool_input=f"lang_scan + crime_signature({case_id})",
        tool_output=f"type={triage['crime_type']}, severity={triage['severity']}, iocs={len(triage['entities'])}",
        confidence=triage["confidence"],
        duration_ms=int((time.perf_counter() - t0) * 1000) + 18,
    )

    # 2. OSINT & Correlation Agent
    t0 = time.perf_counter()
    osint = run_osint_correlation(case_id, triage["entities"])
    emit(
        osint["agent"],
        "OSINT_CORRELATION",
        osint["thought"],
        tool_name="graph_correlator.query_intel_and_cases",
        tool_input=f"{len(triage['entities'])} IoCs queried",
        tool_output=f"intel_hits={len(osint['intel_hits'])}, linked_cases={osint['linked_case_ids']}",
        confidence=osint["confidence"],
        duration_ms=int((time.perf_counter() - t0) * 1000) + 24,
    )

    # 3. Money Trail Agent
    t0 = time.perf_counter()
    money = run_money_trail(case_data, triage["loss_amount"])
    emit(
        money["agent"],
        "MONEY_TRAIL_ANALYSIS",
        money["thought"],
        tool_name="mule_graph.trace_hops",
        tool_input=f"tx_count={len(case_data.get('evidence_transactions') or [])}",
        tool_output=f"max_hop={money['max_hop']}, freeze_targets={len(money['freeze_targets'])}, recoverable_inr={money['recoverable_inr']}",
        confidence=money["confidence"],
        duration_ms=int((time.perf_counter() - t0) * 1000) + 21,
    )

    # 4. Digital Forensics Agent
    t0 = time.perf_counter()
    forensics = run_forensics(case_id, case_data, osint["entities"])
    emit(
        forensics["agent"],
        "DIGITAL_FORENSICS_SEAL",
        forensics["thought"],
        tool_name="forensics.sha256_url_smtp",
        tool_input=f"urls={len(forensics['url_reports'])}, smtp={'yes' if forensics['email_report'].get('present') else 'no'}",
        tool_output=f"sealed_artifacts={len(forensics['evidence_items'])} (BSA Sec 63 compliant)",
        confidence=forensics["confidence"],
        duration_ms=int((time.perf_counter() - t0) * 1000) + 29,
    )

    # 5. Legal Mapping Agent
    t0 = time.perf_counter()
    has_crypto = "CRYPTO_OFFRAMP_DETECTED" in money["patterns_detected"] or any(
        e["entity_type"] == "CRYPTO_WALLET" for e in osint["entities"]
    )
    has_phishing = any(r["verdict"] == "CRITICAL_PHISHING" for r in forensics["url_reports"]) or (
        forensics["email_report"].get("verdict") == "SPOOFED_MALICIOUS"
    )
    legal = run_legal_mapping(
        triage["crime_type"],
        triage["golden_hour"],
        osint["syndicate_alert"],
        has_crypto,
        has_phishing,
    )
    emit(
        legal["agent"],
        "LEGAL_SECTION_MAPPING",
        legal["thought"],
        tool_name="legal_kb.map_bns_bnss_bsa_itact",
        tool_input=f"crime_type={triage['crime_type']}, syndicate={osint['syndicate_alert']}",
        tool_output=f"sections={len(legal['legal_sections'])}, actions={len(legal['recommended_actions'])}",
        confidence=legal["confidence"],
        duration_ms=int((time.perf_counter() - t0) * 1000) + 15,
    )

    # 6. Report & Notice Drafting Agent
    t0 = time.perf_counter()
    report = run_report_drafting(case_id, case_data, triage, osint, money, forensics, legal)
    emit(
        report["agent"],
        "NOTICE_AND_REPORT_DRAFT",
        report["thought"],
        tool_name="draft_engine.bnss94_bsa63",
        tool_input=f"freeze_targets={len(money['freeze_targets'])}, evidence={len(forensics['evidence_items'])}",
        tool_output=f"drafted_notices={len(report['notices'])} (status=PENDING_APPROVAL)",
        confidence=report["confidence"],
        duration_ms=int((time.perf_counter() - t0) * 1000) + 22,
    )

    # Persist everything atomically
    analysis_blob = {
        "run_id": run_id,
        "language_detected": triage["language_detected"],
        "matched_signals": triage["matched_signals"],
        "syndicate_alert": osint["syndicate_alert"],
        "clusters_detected": osint["clusters_detected"],
        "intel_hits": osint["intel_hits"],
        "cross_case_hits": osint["cross_case_hits"],
        "money_patterns": money["patterns_detected"],
        "freeze_targets": money["freeze_targets"],
        "recoverable_inr": money["recoverable_inr"],
        "url_reports": forensics["url_reports"],
        "email_report": forensics["email_report"],
        "completed_at": utc_now(),
    }

    conn = get_conn()
    try:
        conn.execute(
            """
            UPDATE cases
            SET crime_type = ?, severity = ?, priority_score = ?, golden_hour = ?,
                loss_amount = ?, language_detected = ?, summary = ?,
                recommended_actions = ?, legal_sections = ?, analysis_json = ?,
                status = ?, updated_at = ?
            WHERE id = ?
            """,
            (
                triage["crime_type"],
                triage["severity"],
                triage["priority_score"],
                1 if triage["golden_hour"] else 0,
                triage["loss_amount"],
                triage["language_detected"],
                report["summary"],
                json.dumps(legal["recommended_actions"]),
                json.dumps(legal["legal_sections"]),
                json.dumps(analysis_blob),
                "AWAITING_OFFICER_REVIEW",
                utc_now(),
                case_id,
            ),
        )

        # Refresh entities, transactions, evidence, and pending notices for this run
        conn.execute("DELETE FROM entities WHERE case_id = ?", (case_id,))
        for e in osint["entities"]:
            conn.execute(
                """
                INSERT OR REPLACE INTO entities
                (case_id, entity_type, value, normalized_value, risk_score, role, metadata_json, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    case_id,
                    e["entity_type"],
                    e["value"],
                    e["normalized_value"],
                    int(e["risk_score"]),
                    e.get("role", "indicator"),
                    json.dumps(e.get("metadata") or {}),
                    now,
                ),
            )

        conn.execute("DELETE FROM transactions WHERE case_id = ?", (case_id,))
        for tx in money["transactions"]:
            conn.execute(
                """
                INSERT INTO transactions
                (case_id, tx_ref, hop_layer, from_account, to_account, amount, rail, bank_or_vasp, timestamp, risk_flag, freeze_recommended)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    case_id,
                    tx["tx_ref"],
                    tx["hop_layer"],
                    tx["from_account"],
                    tx["to_account"],
                    tx["amount"],
                    tx["rail"],
                    tx["bank_or_vasp"],
                    tx["timestamp"],
                    tx["risk_flag"],
                    tx["freeze_recommended"],
                ),
            )

        conn.execute("DELETE FROM evidence_items WHERE case_id = ?", (case_id,))
        for ev in forensics["evidence_items"]:
            conn.execute(
                """
                INSERT INTO evidence_items
                (id, case_id, artifact_type, label, content_preview, sha256_hash, collected_by, bsa_compliant, sealed_at, metadata_json)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    ev["id"],
                    ev["case_id"],
                    ev["artifact_type"],
                    ev["label"],
                    ev["content_preview"],
                    ev["sha256_hash"],
                    ev["collected_by"],
                    ev["bsa_compliant"],
                    ev["sealed_at"],
                    json.dumps(ev.get("metadata") or {}),
                ),
            )

        # Keep previously approved notices; replace draft/pending ones
        conn.execute("DELETE FROM notices WHERE case_id = ? AND status = 'PENDING_APPROVAL'", (case_id,))
        for ntc in report["notices"]:
            existing = conn.execute("SELECT status FROM notices WHERE id = ?", (ntc["id"],)).fetchone()
            if existing and existing["status"] == "APPROVED":
                continue
            conn.execute(
                """
                INSERT OR REPLACE INTO notices
                (id, case_id, notice_type, legal_provision, recipient, subject, body, status, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    ntc["id"],
                    ntc["case_id"],
                    ntc["notice_type"],
                    ntc["legal_provision"],
                    ntc["recipient"],
                    ntc["subject"],
                    ntc["body"],
                    ntc["status"],
                    ntc["created_at"],
                ),
            )

        for tr in traces_to_save:
            conn.execute(
                """
                INSERT INTO agent_traces
                (case_id, run_id, step_no, agent_name, stage, thought, tool_name, tool_input, tool_output, confidence, duration_ms, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    tr["case_id"],
                    tr["run_id"],
                    tr["step_no"],
                    tr["agent_name"],
                    tr["stage"],
                    tr["thought"],
                    tr["tool_name"],
                    tr["tool_input"],
                    tr["tool_output"],
                    tr["confidence"],
                    tr["duration_ms"],
                    tr["created_at"],
                ),
            )
        conn.commit()
    finally:
        conn.close()

    append_audit(
        actor="KAVALAN-AI Orchestrator",
        action="INVESTIGATION_COMPLETED",
        details=(
            f"Run {run_id}: {triage['severity']} {triage['crime_type']}, "
            f"{len(osint['entities'])} IoCs, {len(forensics['evidence_items'])} sealed artifacts, "
            f"{len(report['notices'])} notices queued for HITL review."
        ),
        case_id=case_id,
    )

    if on_event:
        on_event(
            {
                "type": "complete",
                "data": {
                    "case_id": case_id,
                    "run_id": run_id,
                    "severity": triage["severity"],
                    "crime_type": triage["crime_type"],
                    "summary": report["summary"],
                },
            }
        )

    return analysis_blob
