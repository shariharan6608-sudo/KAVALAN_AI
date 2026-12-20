"""SQLite persistence layer for KAVALAN-AI.

Stores cases, extracted entities (IoCs), cross-case graph links, sealed digital
evidence with SHA-256 chain of custody, money-trail transactions, multi-agent
execution traces, human-in-the-loop (HITL) officer approvals, and audit logs.
"""

from __future__ import annotations

import json
import sqlite3
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

DB_PATH = Path(__file__).resolve().parent.parent / "kavalan.db"
_LOCK = threading.Lock()


def utc_now() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def get_conn() -> sqlite3.Connection:
    conn = sqlite3.connect(str(DB_PATH), check_same_thread=False)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL;")
    conn.execute("PRAGMA foreign_keys=ON;")
    return conn


def init_db() -> None:
    with _LOCK:
        conn = get_conn()
        try:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS cases (
                    id TEXT PRIMARY KEY,
                    title TEXT NOT NULL,
                    district TEXT NOT NULL DEFAULT 'Chennai',
                    crime_type TEXT NOT NULL DEFAULT 'Unclassified',
                    severity TEXT NOT NULL DEFAULT 'MEDIUM',
                    priority_score INTEGER NOT NULL DEFAULT 50,
                    golden_hour INTEGER NOT NULL DEFAULT 0,
                    loss_amount REAL NOT NULL DEFAULT 0,
                    currency TEXT NOT NULL DEFAULT 'INR',
                    complainant_alias TEXT NOT NULL DEFAULT 'Anonymous Citizen',
                    channel TEXT NOT NULL DEFAULT 'NCRP Portal',
                    raw_narrative TEXT NOT NULL,
                    evidence_email_headers TEXT DEFAULT '',
                    evidence_urls TEXT DEFAULT '[]',
                    evidence_transactions TEXT DEFAULT '[]',
                    status TEXT NOT NULL DEFAULT 'OPEN',
                    language_detected TEXT DEFAULT 'en',
                    summary TEXT DEFAULT '',
                    recommended_actions TEXT DEFAULT '[]',
                    legal_sections TEXT DEFAULT '[]',
                    analysis_json TEXT DEFAULT '{}',
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS entities (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    case_id TEXT NOT NULL,
                    entity_type TEXT NOT NULL,
                    value TEXT NOT NULL,
                    normalized_value TEXT NOT NULL,
                    risk_score INTEGER NOT NULL DEFAULT 30,
                    role TEXT DEFAULT 'indicator',
                    metadata_json TEXT DEFAULT '{}',
                    created_at TEXT NOT NULL,
                    UNIQUE(case_id, entity_type, normalized_value),
                    FOREIGN KEY(case_id) REFERENCES cases(id) ON DELETE CASCADE
                );

                CREATE TABLE IF NOT EXISTS transactions (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    case_id TEXT NOT NULL,
                    tx_ref TEXT NOT NULL,
                    hop_layer INTEGER NOT NULL DEFAULT 1,
                    from_account TEXT NOT NULL,
                    to_account TEXT NOT NULL,
                    amount REAL NOT NULL,
                    rail TEXT NOT NULL DEFAULT 'UPI',
                    bank_or_vasp TEXT DEFAULT 'Unknown',
                    timestamp TEXT NOT NULL,
                    risk_flag TEXT DEFAULT 'NORMAL',
                    freeze_recommended INTEGER NOT NULL DEFAULT 0,
                    FOREIGN KEY(case_id) REFERENCES cases(id) ON DELETE CASCADE
                );

                CREATE TABLE IF NOT EXISTS evidence_items (
                    id TEXT PRIMARY KEY,
                    case_id TEXT NOT NULL,
                    artifact_type TEXT NOT NULL,
                    label TEXT NOT NULL,
                    content_preview TEXT NOT NULL,
                    sha256_hash TEXT NOT NULL,
                    collected_by TEXT NOT NULL DEFAULT 'KAVALAN-AI Forensics Agent',
                    bsa_compliant INTEGER NOT NULL DEFAULT 1,
                    sealed_at TEXT NOT NULL,
                    metadata_json TEXT DEFAULT '{}',
                    FOREIGN KEY(case_id) REFERENCES cases(id) ON DELETE CASCADE
                );

                CREATE TABLE IF NOT EXISTS agent_traces (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    case_id TEXT NOT NULL,
                    run_id TEXT NOT NULL,
                    step_no INTEGER NOT NULL,
                    agent_name TEXT NOT NULL,
                    stage TEXT NOT NULL,
                    thought TEXT NOT NULL,
                    tool_name TEXT DEFAULT '',
                    tool_input TEXT DEFAULT '',
                    tool_output TEXT DEFAULT '',
                    confidence REAL DEFAULT 0.9,
                    duration_ms INTEGER DEFAULT 0,
                    created_at TEXT NOT NULL,
                    FOREIGN KEY(case_id) REFERENCES cases(id) ON DELETE CASCADE
                );

                CREATE TABLE IF NOT EXISTS notices (
                    id TEXT PRIMARY KEY,
                    case_id TEXT NOT NULL,
                    notice_type TEXT NOT NULL,
                    legal_provision TEXT NOT NULL,
                    recipient TEXT NOT NULL,
                    subject TEXT NOT NULL,
                    body TEXT NOT NULL,
                    status TEXT NOT NULL DEFAULT 'PENDING_APPROVAL',
                    approved_by TEXT DEFAULT '',
                    approved_at TEXT DEFAULT '',
                    rejection_reason TEXT DEFAULT '',
                    created_at TEXT NOT NULL,
                    FOREIGN KEY(case_id) REFERENCES cases(id) ON DELETE CASCADE
                );

                CREATE TABLE IF NOT EXISTS threat_intel (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    entity_type TEXT NOT NULL,
                    normalized_value TEXT NOT NULL,
                    label TEXT NOT NULL,
                    syndicate_cluster TEXT DEFAULT '',
                    risk_score INTEGER NOT NULL DEFAULT 80,
                    source TEXT NOT NULL,
                    notes TEXT DEFAULT '',
                    UNIQUE(entity_type, normalized_value)
                );

                CREATE TABLE IF NOT EXISTS audit_log (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    case_id TEXT DEFAULT '',
                    actor TEXT NOT NULL,
                    action TEXT NOT NULL,
                    details TEXT DEFAULT '',
                    prev_hash TEXT DEFAULT '',
                    entry_hash TEXT DEFAULT '',
                    created_at TEXT NOT NULL
                );
                """
            )
            conn.commit()
        finally:
            conn.close()


def append_audit(actor: str, action: str, details: str = "", case_id: str = "") -> dict[str, Any]:
    """Append a tamper-evident hash-chained audit record."""
    import hashlib

    with _LOCK:
        conn = get_conn()
        try:
            row = conn.execute("SELECT entry_hash FROM audit_log ORDER BY id DESC LIMIT 1").fetchone()
            prev_hash = row["entry_hash"] if row else "0" * 64
            now = utc_now()
            payload = f"{prev_hash}|{now}|{case_id}|{actor}|{action}|{details}"
            entry_hash = hashlib.sha256(payload.encode("utf-8")).hexdigest()
            conn.execute(
                """
                INSERT INTO audit_log (case_id, actor, action, details, prev_hash, entry_hash, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (case_id, actor, action, details, prev_hash, entry_hash, now),
            )
            conn.commit()
            return {
                "case_id": case_id,
                "actor": actor,
                "action": action,
                "details": details,
                "prev_hash": prev_hash,
                "entry_hash": entry_hash,
                "created_at": now,
            }
        finally:
            conn.close()


def verify_audit_chain() -> dict[str, Any]:
    """Verify integrity of the SHA-256 hash-chained audit log."""
    import hashlib

    conn = get_conn()
    try:
        rows = conn.execute("SELECT * FROM audit_log ORDER BY id ASC").fetchall()
        expected_prev = "0" * 64
        for idx, r in enumerate(rows, start=1):
            payload = f"{r['prev_hash']}|{r['created_at']}|{r['case_id']}|{r['actor']}|{r['action']}|{r['details']}"
            recomputed = hashlib.sha256(payload.encode("utf-8")).hexdigest()
            if r["prev_hash"] != expected_prev or r["entry_hash"] != recomputed:
                return {"valid": False, "entries": len(rows), "broken_at": idx}
            expected_prev = r["entry_hash"]
        return {"valid": True, "entries": len(rows), "tip_hash": expected_prev if rows else "0" * 64}
    finally:
        conn.close()


def _parse_case_row(row: sqlite3.Row) -> dict[str, Any]:
    d = dict(row)
    for field in ("evidence_urls", "evidence_transactions", "recommended_actions", "legal_sections"):
        try:
            d[field] = json.loads(d.get(field) or "[]")
        except Exception:
            d[field] = []
    try:
        d["analysis_json"] = json.loads(d.get("analysis_json") or "{}")
    except Exception:
        d["analysis_json"] = {}
    d["golden_hour"] = bool(d.get("golden_hour"))
    return d


def list_cases() -> list[dict[str, Any]]:
    conn = get_conn()
    try:
        rows = conn.execute(
            "SELECT * FROM cases ORDER BY priority_score DESC, created_at DESC"
        ).fetchall()
        result = []
        for r in rows:
            case = _parse_case_row(r)
            case["entity_count"] = conn.execute(
                "SELECT COUNT(*) AS c FROM entities WHERE case_id = ?", (case["id"],)
            ).fetchone()["c"]
            case["evidence_count"] = conn.execute(
                "SELECT COUNT(*) AS c FROM evidence_items WHERE case_id = ?", (case["id"],)
            ).fetchone()["c"]
            case["pending_notices"] = conn.execute(
                "SELECT COUNT(*) AS c FROM notices WHERE case_id = ? AND status = 'PENDING_APPROVAL'",
                (case["id"],),
            ).fetchone()["c"]
            result.append(case)
        return result
    finally:
        conn.close()


def get_case_detail(case_id: str) -> dict[str, Any] | None:
    conn = get_conn()
    try:
        row = conn.execute("SELECT * FROM cases WHERE id = ?", (case_id,)).fetchone()
        if not row:
            return None
        case = _parse_case_row(row)
        entities = [
            {**dict(r), "metadata": json.loads(r["metadata_json"] or "{}")}
            for r in conn.execute(
                "SELECT * FROM entities WHERE case_id = ? ORDER BY risk_score DESC, id ASC", (case_id,)
            ).fetchall()
        ]
        transactions = [
            dict(r)
            for r in conn.execute(
                "SELECT * FROM transactions WHERE case_id = ? ORDER BY hop_layer ASC, id ASC", (case_id,)
            ).fetchall()
        ]
        evidence = [
            {**dict(r), "bsa_compliant": bool(r["bsa_compliant"]), "metadata": json.loads(r["metadata_json"] or "{}")}
            for r in conn.execute(
                "SELECT * FROM evidence_items WHERE case_id = ? ORDER BY sealed_at ASC", (case_id,)
            ).fetchall()
        ]
        traces = [
            dict(r)
            for r in conn.execute(
                "SELECT * FROM agent_traces WHERE case_id = ? ORDER BY id DESC LIMIT 120", (case_id,)
            ).fetchall()
        ]
        traces.reverse()
        notices = [
            dict(r)
            for r in conn.execute(
                "SELECT * FROM notices WHERE case_id = ? ORDER BY created_at DESC", (case_id,)
            ).fetchall()
        ]

        # Find linked cases sharing any normalized entity
        linked_rows = conn.execute(
            """
            SELECT e2.case_id, c2.title, c2.crime_type, c2.district, c2.loss_amount,
                   e1.entity_type, e1.value
            FROM entities e1
            JOIN entities e2
              ON e1.entity_type = e2.entity_type
             AND e1.normalized_value = e2.normalized_value
             AND e1.case_id != e2.case_id
            JOIN cases c2 ON c2.id = e2.case_id
            WHERE e1.case_id = ?
            ORDER BY e2.case_id
            """,
            (case_id,),
        ).fetchall()
        linked_map: dict[str, dict[str, Any]] = {}
        for lr in linked_rows:
            cid = lr["case_id"]
            if cid not in linked_map:
                linked_map[cid] = {
                    "case_id": cid,
                    "title": lr["title"],
                    "crime_type": lr["crime_type"],
                    "district": lr["district"],
                    "loss_amount": lr["loss_amount"],
                    "shared_entities": [],
                }
            linked_map[cid]["shared_entities"].append(
                {"entity_type": lr["entity_type"], "value": lr["value"]}
            )

        case["entities"] = entities
        case["transactions"] = transactions
        case["evidence"] = evidence
        case["traces"] = traces
        case["notices"] = notices
        case["linked_cases"] = list(linked_map.values())
        return case
    finally:
        conn.close()


def get_global_graph() -> dict[str, Any]:
    """Build cross-case entity & syndicate correlation graph for visualization."""
    conn = get_conn()
    try:
        cases = conn.execute(
            "SELECT id, title, crime_type, severity, district, loss_amount, golden_hour FROM cases"
        ).fetchall()
        entities = conn.execute("SELECT * FROM entities").fetchall()
        intel_rows = conn.execute("SELECT * FROM threat_intel").fetchall()
        intel_map = {(r["entity_type"], r["normalized_value"]): dict(r) for r in intel_rows}

        nodes: dict[str, dict[str, Any]] = {}
        edges: list[dict[str, Any]] = []
        entity_case_counts: dict[str, set[str]] = {}

        for c in cases:
            nid = f"CASE:{c['id']}"
            nodes[nid] = {
                "id": nid,
                "label": c["id"],
                "sublabel": c["title"][:34],
                "type": "CASE",
                "severity": c["severity"],
                "district": c["district"],
                "crime_type": c["crime_type"],
                "loss_amount": c["loss_amount"],
                "golden_hour": bool(c["golden_hour"]),
                "risk_score": 95 if c["severity"] == "CRITICAL" else (75 if c["severity"] == "HIGH" else 50),
            }

        for e in entities:
            key = (e["entity_type"], e["normalized_value"])
            nid = f"ENT:{e['entity_type']}:{e['normalized_value']}"
            entity_case_counts.setdefault(nid, set()).add(e["case_id"])
            intel = intel_map.get(key)
            if nid not in nodes:
                nodes[nid] = {
                    "id": nid,
                    "label": e["value"],
                    "sublabel": e["entity_type"],
                    "type": e["entity_type"],
                    "risk_score": max(e["risk_score"], intel["risk_score"] if intel else 0),
                    "syndicate_cluster": intel["syndicate_cluster"] if intel else "",
                    "threat_label": intel["label"] if intel else "",
                    "case_count": 0,
                }
            else:
                nodes[nid]["risk_score"] = max(nodes[nid]["risk_score"], e["risk_score"])

            edges.append(
                {
                    "source": f"CASE:{e['case_id']}",
                    "target": nid,
                    "label": e["role"] or "linked",
                    "type": "case_entity",
                }
            )

        # Mark syndicate hubs (entities appearing across 2+ cases or known intel)
        hubs = []
        for nid, cset in entity_case_counts.items():
            nodes[nid]["case_count"] = len(cset)
            if len(cset) >= 2 or nodes[nid].get("syndicate_cluster"):
                nodes[nid]["is_hub"] = True
                if len(cset) >= 2:
                    hubs.append(
                        {
                            "id": nid,
                            "value": nodes[nid]["label"],
                            "type": nodes[nid]["type"],
                            "cases": sorted(cset),
                            "syndicate_cluster": nodes[nid].get("syndicate_cluster", "Suspected Mule Cluster"),
                            "risk_score": nodes[nid]["risk_score"],
                        }
                    )

        return {
            "nodes": list(nodes.values()),
            "edges": edges,
            "syndicate_hubs": sorted(hubs, key=lambda h: (-len(h["cases"]), -h["risk_score"])),
        }
    finally:
        conn.close()


def get_dashboard_stats() -> dict[str, Any]:
    conn = get_conn()
    try:
        total_cases = conn.execute("SELECT COUNT(*) AS c FROM cases").fetchone()["c"]
        golden_hour = conn.execute("SELECT COUNT(*) AS c FROM cases WHERE golden_hour = 1").fetchone()["c"]
        critical_cases = conn.execute("SELECT COUNT(*) AS c FROM cases WHERE severity = 'CRITICAL'").fetchone()["c"]
        total_loss = conn.execute("SELECT COALESCE(SUM(loss_amount), 0) AS s FROM cases").fetchone()["s"]
        total_entities = conn.execute("SELECT COUNT(DISTINCT entity_type || ':' || normalized_value) AS c FROM entities").fetchone()["c"]
        total_evidence = conn.execute("SELECT COUNT(*) AS c FROM evidence_items").fetchone()["c"]
        pending_notices = conn.execute("SELECT COUNT(*) AS c FROM notices WHERE status = 'PENDING_APPROVAL'").fetchone()["c"]
        approved_notices = conn.execute("SELECT COUNT(*) AS c FROM notices WHERE status = 'APPROVED'").fetchone()["c"]
        total_traces = conn.execute("SELECT COUNT(*) AS c FROM agent_traces").fetchone()["c"]
        syndicate_links = conn.execute(
            """
            SELECT COUNT(*) AS c FROM (
                SELECT entity_type, normalized_value
                FROM entities
                GROUP BY entity_type, normalized_value
                HAVING COUNT(DISTINCT case_id) >= 2
            )
            """
        ).fetchone()["c"]
        by_type = [
            {"crime_type": r["crime_type"], "count": r["c"], "loss": r["loss"]}
            for r in conn.execute(
                "SELECT crime_type, COUNT(*) AS c, COALESCE(SUM(loss_amount), 0) AS loss FROM cases GROUP BY crime_type ORDER BY c DESC"
            ).fetchall()
        ]
        by_district = [
            {"district": r["district"], "count": r["c"], "loss": r["loss"]}
            for r in conn.execute(
                "SELECT district, COUNT(*) AS c, COALESCE(SUM(loss_amount), 0) AS loss FROM cases GROUP BY district ORDER BY c DESC"
            ).fetchall()
        ]
        freeze_amount = conn.execute(
            "SELECT COALESCE(SUM(amount), 0) AS s FROM transactions WHERE freeze_recommended = 1"
        ).fetchone()["s"]
        return {
            "total_cases": total_cases,
            "golden_hour_cases": golden_hour,
            "critical_cases": critical_cases,
            "total_loss_inr": round(float(total_loss), 2),
            "recoverable_freeze_inr": round(float(freeze_amount), 2),
            "unique_entities": total_entities,
            "sealed_evidence": total_evidence,
            "pending_notices": pending_notices,
            "approved_notices": approved_notices,
            "agent_trace_steps": total_traces,
            "syndicate_hubs": syndicate_links,
            "by_type": by_type,
            "by_district": by_district,
            "audit_chain": verify_audit_chain(),
        }
    finally:
        conn.close()
