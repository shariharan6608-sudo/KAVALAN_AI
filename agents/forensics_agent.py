"""Agent 4: Digital Forensics & Artifact Agent.

Performs automated inspection of phishing URLs and raw email headers, then
seals every piece of digital evidence with a SHA-256 cryptographic hash for
chain-of-custody integrity under Section 63, BSA 2023.
"""

from __future__ import annotations

from typing import Any

from core.db import utc_now
from core.forensics import analyze_email_headers, analyze_url, sha256_text


def run_forensics(case_id: str, case_data: dict[str, Any], entities: list[dict[str, Any]]) -> dict[str, Any]:
    now = utc_now()
    evidence_items: list[dict[str, Any]] = []

    # 1. Seal complaint narrative
    narrative = case_data.get("raw_narrative", "")
    ev_seq = 1
    evidence_items.append(
        {
            "id": f"EV-{case_id}-{ev_seq:02d}",
            "case_id": case_id,
            "artifact_type": "COMPLAINT_NARRATIVE",
            "label": "Original Complainant Statement / FIR Intake",
            "content_preview": narrative[:220],
            "sha256_hash": sha256_text(narrative),
            "collected_by": "KAVALAN-AI Forensics Agent",
            "bsa_compliant": 1,
            "sealed_at": now,
            "metadata": {"byte_length": len(narrative.encode("utf-8"))},
        }
    )
    ev_seq += 1

    # 2. Analyze URLs (from submission + extracted entities)
    seen_urls: set[str] = set()
    candidate_urls: list[str] = list(case_data.get("evidence_urls") or [])
    for ent in entities:
        if ent["entity_type"] == "URL":
            candidate_urls.append(ent["value"])

    url_reports: list[dict[str, Any]] = []
    for u in candidate_urls:
        u_clean = u.strip()
        if not u_clean or u_clean.lower() in seen_urls:
            continue
        seen_urls.add(u_clean.lower())
        rep = analyze_url(u_clean)
        url_reports.append(rep)
        evidence_items.append(
            {
                "id": f"EV-{case_id}-{ev_seq:02d}",
                "case_id": case_id,
                "artifact_type": "PHISHING_URL",
                "label": f"URL Artifact ({rep['verdict']})",
                "content_preview": u_clean[:220],
                "sha256_hash": sha256_text(u_clean),
                "collected_by": "KAVALAN-AI Forensics Agent",
                "bsa_compliant": 1,
                "sealed_at": now,
                "metadata": rep,
            }
        )
        ev_seq += 1

    # 3. Analyze Email Headers
    headers_raw = case_data.get("evidence_email_headers") or ""
    email_report = analyze_email_headers(headers_raw)
    if email_report.get("present"):
        evidence_items.append(
            {
                "id": f"EV-{case_id}-{ev_seq:02d}",
                "case_id": case_id,
                "artifact_type": "EMAIL_HEADERS",
                "label": f"Raw SMTP Headers ({email_report['verdict']})",
                "content_preview": headers_raw[:220],
                "sha256_hash": sha256_text(headers_raw),
                "collected_by": "KAVALAN-AI Forensics Agent",
                "bsa_compliant": 1,
                "sealed_at": now,
                "metadata": email_report,
            }
        )
        ev_seq += 1

    # 4. Seal transaction JSON if present
    txs = case_data.get("evidence_transactions") or []
    if txs:
        import json

        tx_str = json.dumps(txs, sort_keys=True)
        evidence_items.append(
            {
                "id": f"EV-{case_id}-{ev_seq:02d}",
                "case_id": case_id,
                "artifact_type": "PAYMENT_TRAIL_LOG",
                "label": f"Structured Bank / UPI Trail ({len(txs)} transactions)",
                "content_preview": f"{len(txs)} transaction records hashed for BSA Sec 63 certificate.",
                "sha256_hash": sha256_text(tx_str),
                "collected_by": "KAVALAN-AI Forensics Agent",
                "bsa_compliant": 1,
                "sealed_at": now,
                "metadata": {"tx_count": len(txs)},
            }
        )

    critical_urls = sum(1 for r in url_reports if r["verdict"] == "CRITICAL_PHISHING")
    spoofed = email_report.get("verdict") == "SPOOFED_MALICIOUS"

    thought = (
        f"Sealed {len(evidence_items)} digital artifact(s) with SHA-256 hashes (BSA 2023 Sec 63 ready). "
        f"URL scan: {len(url_reports)} analyzed ({critical_urls} critical phishing). "
        f"Email header check: {email_report.get('verdict', 'NOT_PROVIDED')}"
        f"{' — SPF/DKIM/DMARC spoofing confirmed!' if spoofed else '.'}"
    )

    return {
        "agent": "Digital Forensics Agent",
        "evidence_items": evidence_items,
        "url_reports": url_reports,
        "email_report": email_report,
        "confidence": 0.95,
        "thought": thought,
    }
