"""KAVALAN-AI — Agentic AI Cybercrime Investigation Platform (TN Police Hackathon 2026).

Zero-dependency Python backend using stdlib ThreadingHTTPServer, SQLite,
Server-Sent Events (SSE) for real-time multi-agent streaming, SHA-256 hash-chained
audit logging, and optional live Gemini API integration.

Run:
    python app.py
Then open:
    http://localhost:8000
"""

from __future__ import annotations

import json
import mimetypes
import os
import re
import sqlite3
import sys
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlparse

# Ensure package imports work regardless of invocation directory
BASE_DIR = Path(__file__).resolve().parent
if str(BASE_DIR) not in sys.path:
    sys.path.insert(0, str(BASE_DIR))

from agents.orchestrator import run_investigation
from core.db import (
    append_audit,
    get_case_detail,
    get_conn,
    get_dashboard_stats,
    get_global_graph,
    init_db,
    list_cases,
    utc_now,
    verify_audit_chain,
)
from core.forensics import analyze_email_headers, analyze_url
from core.llm import generate_optional_llm, llm_status
from data.seed_cases import seed_database_if_empty

STATIC_DIR = BASE_DIR / "static"


def _next_case_id() -> str:
    conn = get_conn()
    try:
        rows = conn.execute("SELECT id FROM cases WHERE id LIKE 'TNCCW-2026-%'").fetchall()
        max_num = 105
        for r in rows:
            m = re.search(r"(\d+)$", r["id"])
            if m:
                max_num = max(max_num, int(m.group(1)))
        return f"TNCCW-2026-{max_num + 1:04d}"
    finally:
        conn.close()


def _copilot_answer(question: str, case_id: str | None = None) -> dict[str, Any]:
    q = (question or "").strip()
    ql = q.lower()
    stats = get_dashboard_stats()
    graph = get_global_graph()
    case_detail = get_case_detail(case_id) if case_id else None

    # Build grounded context summary for optional live Gemini enhancement
    context_lines = [
        f"Total cases: {stats['total_cases']}, Golden Hour: {stats['golden_hour_cases']}, "
        f"Total Loss: INR {stats['total_loss_inr']:,.0f}, Freezable: INR {stats['recoverable_freeze_inr']:,.0f}, "
        f"Syndicate hubs: {stats['syndicate_hubs']}, Pending HITL notices: {stats['pending_notices']}.",
        "Top cross-case hubs: "
        + ", ".join(f"{h['value']} ({len(h['cases'])} cases)" for h in graph["syndicate_hubs"][:5]),
    ]
    if case_detail:
        context_lines.append(
            f"Active Case {case_detail['id']}: {case_detail['title']} | {case_detail['crime_type']} | "
            f"{case_detail['severity']} | Loss INR {case_detail['loss_amount']:,.0f} | "
            f"Linked cases: {[lc['case_id'] for lc in case_detail['linked_cases']]} | "
            f"Entities: {len(case_detail['entities'])} | Evidence: {len(case_detail['evidence'])} | "
            f"Summary: {case_detail['summary']}"
        )

    llm_reply = generate_optional_llm(
        prompt=f"Context:\n{chr(10).join(context_lines)}\n\nInvestigating Officer Question: {q}\nAnswer concisely with bullet points, citing exact case IDs, amounts, IoCs, and BNS/BNSS/BSA sections.",
        system_instruction="You are KAVALAN-AI, a Tamil Nadu Police Cyber Crime Wing investigation copilot. Be factual, concise, and never invent case IDs or evidence not present in the context.",
    )
    if llm_reply:
        return {"answer": llm_reply, "engine": "gemini-live", "sources": ["Live SQLite Case DB", "Threat Intel Graph"]}

    # Deterministic, deeply grounded local copilot reasoning
    if any(w in ql for w in ("syndicate", "link", "cluster", "connected", "hub", "ring", "same")):
        hubs = graph["syndicate_hubs"]
        if not hubs:
            return {
                "answer": "No cross-case syndicate overlaps have been detected yet across the active database.",
                "engine": "local-graph-copilot",
                "sources": ["Cross-Case Entity Graph"],
            }
        lines = ["**Active Cross-District Syndicate Clusters Detected:**"]
        for h in hubs[:6]:
            lines.append(
                f"- `{h['value']}` ({h['type']}, Risk **{h['risk_score']}/100**) links **{', '.join(h['cases'])}** "
                f"— Cluster: *{h['syndicate_cluster'] or 'Unnamed Mule Hub'}*"
            )
        lines.append("\n**Recommended Action:** Consolidate linked FIRs under **BNS 2023 Sec 111 / Sec 61(2)** and issue coordinated **Sec 94/106 BNSS** freeze notices.")
        return {"answer": "\n".join(lines), "engine": "local-graph-copilot", "sources": ["Entity Graph", "Threat Intel DB"]}

    if any(w in ql for w in ("golden hour", "urgent", "priority", "first", "freeze")):
        cases = [c for c in list_cases() if c["golden_hour"] or c["severity"] == "CRITICAL"]
        lines = ["**Immediate Golden Hour & Critical Priority Queue:**"]
        for c in cases[:5]:
            tag = "GOLDEN HOUR" if c["golden_hour"] else c["severity"]
            lines.append(
                f"- **{c['id']}** ({c['district']}) — `{tag}` | {c['crime_type']} | Loss **₹{c['loss_amount']:,.0f}** | Pending Notices: **{c['pending_notices']}**"
            )
        lines.append(f"\nTotal traceable non-crypto exposure flagged for urgent freeze: **₹{stats['recoverable_freeze_inr']:,.0f}**.")
        return {"answer": "\n".join(lines), "engine": "local-graph-copilot", "sources": ["Case Triage DB", "Money Trail Engine"]}

    if any(w in ql for w in ("law", "section", "bns", "bnss", "bsa", "legal", "it act", "fir")):
        if case_detail:
            lines = [f"**Statutory Mapping for `{case_detail['id']}` ({case_detail['crime_type']}):**"]
            for s in case_detail.get("legal_sections", []):
                lines.append(f"- **{s['statute']} {s['section']}** — {s['title']}: {s['relevance']}")
            return {"answer": "\n".join(lines), "engine": "local-graph-copilot", "sources": ["Indian Cyber Law KB (BNS/BNSS/BSA 2023)"]}
        return {
            "answer": (
                "**Key Applicable Indian Cybercrime Statutes (2026 Framework):**\n"
                "- **BNS 2023 Sec 318(4):** Cheating & dishonestly inducing property delivery (UPI/task/investment scams)\n"
                "- **BNS 2023 Sec 319(2) & 204:** Personation & impersonating a public servant (Digital Arrest)\n"
                "- **BNS 2023 Sec 111 / 61(2):** Organised cybercrime / syndicate conspiracy\n"
                "- **IT Act 2000 Sec 66C & 66D:** Identity theft & online cheating by personation\n"
                "- **BNSS 2023 Sec 94 & 106:** Notice for Bank/NPCI/TSP logs & freezing proceeds\n"
                "- **BSA 2023 Sec 63:** Mandatory SHA-256 certificate for electronic evidence admissibility"
            ),
            "engine": "local-graph-copilot",
            "sources": ["Indian Cyber Law KB"],
        }

    if case_detail:
        linked = ", ".join(lc["case_id"] for lc in case_detail["linked_cases"]) or "None yet"
        top_iocs = ", ".join(f"`{e['value']}`" for e in case_detail["entities"][:5])
        return {
            "answer": (
                f"**Case Intelligence Brief — `{case_detail['id']}` ({case_detail['district']})**\n"
                f"- **Classification:** {case_detail['crime_type']} (`{case_detail['severity']}`, Priority {case_detail['priority_score']}/100)\n"
                f"- **Loss Amount:** ₹{case_detail['loss_amount']:,.0f} | Language: {case_detail['language_detected']}\n"
                f"- **Top IoCs:** {top_iocs or 'None extracted'}\n"
                f"- **Cross-Case Links:** {linked}\n"
                f"- **Evidence Sealed:** {len(case_detail['evidence'])} SHA-256 BSA Sec 63 artifacts\n"
                f"- **Next Step:** Review & approve pending **Section 94 BNSS** notices in the HITL Approvals tab."
            ),
            "engine": "local-graph-copilot",
            "sources": [f"Case {case_detail['id']}", "Forensics Ledger"],
        }

    # Global overview fallback
    return {
        "answer": (
            f"**TNCCW Command Summary (KAVALAN-AI)**\n"
            f"- **Active Cases:** {stats['total_cases']} ({stats['golden_hour_cases']} Golden Hour, {stats['critical_cases']} Critical)\n"
            f"- **Total Reported Loss:** ₹{stats['total_loss_inr']:,.0f} | **Flagged Freezable Trail:** ₹{stats['recoverable_freeze_inr']:,.0f}\n"
            f"- **Cross-Case Syndicate Hubs:** {stats['syndicate_hubs']} shared IoCs detected\n"
            f"- **Pending Officer Approvals (HITL):** {stats['pending_notices']} notices ready for review\n"
            f"- **Audit Chain Status:** {'VERIFIED INTACT' if stats['audit_chain']['valid'] else 'ALERT'} ({stats['audit_chain']['entries']} entries)\n\n"
            "Try asking: *\"Show syndicate clusters\"*, *\"Which cases are Golden Hour urgent?\"*, or *\"What BNS/BNSS sections apply?\"*"
        ),
        "engine": "local-graph-copilot",
        "sources": ["Global Case Dashboard", "Audit Ledger"],
    }


class KavalanHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
        # Keep console output crisp and readable
        sys.stdout.write(f"[KAVALAN] {self.address_string()} - {format % args}\n")

    def _send_json(self, data: Any, status: int = 200) -> None:
        raw = json.dumps(data, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(raw)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(raw)

    def _read_json(self) -> dict[str, Any]:
        length = int(self.headers.get("Content-Length") or "0")
        if length <= 0:
            return {}
        body = self.rfile.read(length)
        return json.loads(body.decode("utf-8"))

    def _serve_static(self, rel_path: str) -> None:
        clean = rel_path.lstrip("/") or "index.html"
        target = (STATIC_DIR / clean).resolve()
        if not str(target).startswith(str(STATIC_DIR.resolve())) or not target.is_file():
            target = STATIC_DIR / "index.html"
        content = target.read_bytes()
        mime, _ = mimetypes.guess_type(str(target))
        self.send_response(200)
        self.send_header("Content-Type", f"{mime or 'application/octet-stream'}; charset=utf-8" if (mime or "").startswith(("text/", "application/javascript")) else (mime or "application/octet-stream"))
        self.send_header("Content-Length", str(len(content)))
        self.end_headers()
        self.wfile.write(content)

    def do_GET(self) -> None:
        parsed = urlparse(self.path)
        path = parsed.path
        qs = parse_qs(parsed.query)

        try:
            if path == "/api/health":
                return self._send_json({"status": "ok", "service": "KAVALAN-AI", "llm": llm_status()})

            if path == "/api/stats":
                data = get_dashboard_stats()
                data["llm"] = llm_status()
                return self._send_json(data)

            if path == "/api/cases":
                return self._send_json({"cases": list_cases()})

            if path.startswith("/api/cases/") and path.endswith("/stream"):
                case_id = path.split("/")[3]
                return self._handle_case_stream(case_id)

            if path.startswith("/api/cases/"):
                case_id = path.split("/")[3]
                detail = get_case_detail(case_id)
                if not detail:
                    return self._send_json({"error": "Case not found"}, status=404)
                return self._send_json(detail)

            if path == "/api/graph":
                return self._send_json(get_global_graph())

            if path == "/api/notices":
                status_filter = (qs.get("status") or [""])[0].strip().upper()
                conn = get_conn()
                try:
                    if status_filter:
                        rows = conn.execute(
                            """
                            SELECT n.*, c.title AS case_title, c.district, c.severity, c.golden_hour
                            FROM notices n JOIN cases c ON c.id = n.case_id
                            WHERE n.status = ?
                            ORDER BY c.golden_hour DESC, n.created_at DESC
                            """,
                            (status_filter,),
                        ).fetchall()
                    else:
                        rows = conn.execute(
                            """
                            SELECT n.*, c.title AS case_title, c.district, c.severity, c.golden_hour
                            FROM notices n JOIN cases c ON c.id = n.case_id
                            ORDER BY CASE n.status WHEN 'PENDING_APPROVAL' THEN 0 ELSE 1 END, n.created_at DESC
                            """
                        ).fetchall()
                    return self._send_json({"notices": [dict(r) for r in rows]})
                finally:
                    conn.close()

            if path == "/api/audit":
                conn = get_conn()
                try:
                    rows = conn.execute("SELECT * FROM audit_log ORDER BY id DESC LIMIT 100").fetchall()
                    return self._send_json({"entries": [dict(r) for r in rows], "verification": verify_audit_chain()})
                finally:
                    conn.close()

            if path == "/api/intel":
                conn = get_conn()
                try:
                    rows = conn.execute("SELECT * FROM threat_intel ORDER BY risk_score DESC").fetchall()
                    return self._send_json({"items": [dict(r) for r in rows]})
                finally:
                    conn.close()

            # Static frontend
            return self._serve_static(path)
        except Exception as exc:
            return self._send_json({"error": str(exc)}, status=500)

    def _handle_case_stream(self, case_id: str) -> None:
        conn = get_conn()
        try:
            row = conn.execute("SELECT * FROM cases WHERE id = ?", (case_id,)).fetchone()
        finally:
            conn.close()
        if not row:
            return self._send_json({"error": "Case not found"}, status=404)

        case_data = dict(row)
        for field in ("evidence_urls", "evidence_transactions"):
            try:
                case_data[field] = json.loads(case_data.get(field) or "[]")
            except Exception:
                case_data[field] = []

        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream; charset=utf-8")
        self.send_header("Cache-Control", "no-cache")
        self.send_header("Connection", "close")
        self.end_headers()

        def emit_sse(event: dict[str, Any]) -> None:
            chunk = f"data: {json.dumps(event, ensure_ascii=False)}\n\n".encode("utf-8")
            self.wfile.write(chunk)
            self.wfile.flush()

        try:
            run_investigation(case_id, case_data, on_event=emit_sse, emit_delay=0.35)
        except (BrokenPipeError, ConnectionResetError):
            pass

    def do_POST(self) -> None:
        parsed = urlparse(self.path)
        path = parsed.path

        try:
            body = self._read_json()

            if path == "/api/cases":
                narrative = (body.get("raw_narrative") or "").strip()
                if not narrative:
                    return self._send_json({"error": "Complaint narrative is required."}, status=400)
                case_id = _next_case_id()
                now = utc_now()
                urls = body.get("evidence_urls") or []
                if isinstance(urls, str):
                    urls = [u.strip() for u in re.split(r"[\n,]+", urls) if u.strip()]
                txs = body.get("evidence_transactions") or []
                if isinstance(txs, str):
                    try:
                        txs = json.loads(txs) if txs.strip() else []
                    except json.JSONDecodeError:
                        txs = []

                case_data = {
                    "id": case_id,
                    "title": (body.get("title") or "").strip() or f"New Cybercrime Complaint ({body.get('district', 'Chennai')})",
                    "district": (body.get("district") or "Chennai").strip(),
                    "complainant_alias": (body.get("complainant_alias") or "Citizen Reporter").strip(),
                    "channel": (body.get("channel") or "NCRP / 1930 Helpline").strip(),
                    "loss_amount": float(body.get("loss_amount") or 0),
                    "golden_hour": bool(body.get("golden_hour")),
                    "raw_narrative": narrative,
                    "evidence_email_headers": (body.get("evidence_email_headers") or "").strip(),
                    "evidence_urls": urls,
                    "evidence_transactions": txs,
                }

                conn = get_conn()
                try:
                    conn.execute(
                        """
                        INSERT INTO cases
                        (id, title, district, complainant_alias, channel, loss_amount, golden_hour,
                         raw_narrative, evidence_email_headers, evidence_urls, evidence_transactions,
                         status, created_at, updated_at)
                        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'INGESTED', ?, ?)
                        """,
                        (
                            case_id,
                            case_data["title"],
                            case_data["district"],
                            case_data["complainant_alias"],
                            case_data["channel"],
                            case_data["loss_amount"],
                            1 if case_data["golden_hour"] else 0,
                            case_data["raw_narrative"],
                            case_data["evidence_email_headers"],
                            json.dumps(urls),
                            json.dumps(txs),
                            now,
                            now,
                        ),
                    )
                    conn.commit()
                finally:
                    conn.close()

                append_audit("Intake Desk", "CASE_CREATED", f"Created {case_id} ({case_data['district']}).", case_id=case_id)

                if body.get("auto_run", True):
                    run_investigation(case_id, case_data)

                return self._send_json(get_case_detail(case_id), status=HTTPStatus.CREATED)

            if path.startswith("/api/cases/") and path.endswith("/investigate"):
                case_id = path.split("/")[3]
                conn = get_conn()
                try:
                    row = conn.execute("SELECT * FROM cases WHERE id = ?", (case_id,)).fetchone()
                finally:
                    conn.close()
                if not row:
                    return self._send_json({"error": "Case not found"}, status=404)
                case_data = dict(row)
                case_data["evidence_urls"] = json.loads(case_data.get("evidence_urls") or "[]")
                case_data["evidence_transactions"] = json.loads(case_data.get("evidence_transactions") or "[]")
                run_investigation(case_id, case_data)
                return self._send_json(get_case_detail(case_id))

            if path.startswith("/api/notices/") and path.endswith("/decision"):
                notice_id = path.split("/")[3]
                decision = (body.get("decision") or "").upper()
                officer = (body.get("officer") or "Inspector, Cyber Crime Wing").strip()
                reason = (body.get("reason") or "").strip()
                if decision not in ("APPROVED", "REJECTED"):
                    return self._send_json({"error": "Decision must be APPROVED or REJECTED"}, status=400)
                conn = get_conn()
                try:
                    row = conn.execute("SELECT * FROM notices WHERE id = ?", (notice_id,)).fetchone()
                    if not row:
                        return self._send_json({"error": "Notice not found"}, status=404)
                    now = utc_now()
                    conn.execute(
                        """
                        UPDATE notices
                        SET status = ?, approved_by = ?, approved_at = ?, rejection_reason = ?
                        WHERE id = ?
                        """,
                        (decision, officer, now, reason, notice_id),
                    )
                    conn.commit()
                    case_id = row["case_id"]
                finally:
                    conn.close()
                append_audit(
                    actor=officer,
                    action=f"NOTICE_{decision}",
                    details=f"{notice_id} ({row['notice_type']})" + (f" | Note: {reason}" if reason else ""),
                    case_id=case_id,
                )
                return self._send_json({"status": "ok", "notice_id": notice_id, "decision": decision})

            if path == "/api/forensics/url":
                url = (body.get("url") or "").strip()
                if not url:
                    return self._send_json({"error": "URL is required"}, status=400)
                return self._send_json(analyze_url(url))

            if path == "/api/forensics/email":
                headers = body.get("headers") or ""
                return self._send_json(analyze_email_headers(headers))

            if path == "/api/copilot":
                question = (body.get("question") or "").strip()
                if not question:
                    return self._send_json({"error": "Question is required"}, status=400)
                return self._send_json(_copilot_answer(question, body.get("case_id")))

            if path == "/api/admin/reset":
                seed_database_if_empty(force=True)
                return self._send_json({"status": "reset", "stats": get_dashboard_stats()})

            return self._send_json({"error": "Endpoint not found"}, status=404)
        except json.JSONDecodeError:
            return self._send_json({"error": "Invalid JSON payload"}, status=400)
        except sqlite3.Error as exc:
            return self._send_json({"error": f"Database error: {exc}"}, status=500)
        except Exception as exc:
            return self._send_json({"error": str(exc)}, status=500)


def main() -> None:
    init_db()
    seeded = seed_database_if_empty(force=False)
    port = int(os.environ.get("PORT", "8000"))
    host = os.environ.get("HOST", "127.0.0.1")
    server = ThreadingHTTPServer((host, port), KavalanHandler)
    print("=" * 68)
    print("  KAVALAN-AI  |  Agentic AI Cybercrime Investigation Platform")
    print("  TN Police Hackathon 2026 — Cyber Crime Wing Edition")
    print("=" * 68)
    print(f"  Server URL : http://{host}:{port}")
    print(f"  AI Engine  : {llm_status()['mode']} ({llm_status()['model']})")
    print(f"  Seed Data  : {'Loaded 5 TN cases + syndicate links' if seeded else 'Existing DB loaded'}")
    print("  Press Ctrl+C to stop.")
    print("=" * 68)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nShutting down KAVALAN-AI...")
        server.server_close()


if __name__ == "__main__":
    main()
