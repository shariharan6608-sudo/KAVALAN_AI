"""Agent 6: Report & Notice Drafting Agent.

Drafts court-ready, human-reviewed legal & operational notices:
1. Section 94 & 106 BNSS 2023 Bank / NPCI Debit-Freeze & KYC Requisition Notice
2. Section 94 BNSS 2023 Telecom / ISP / Registrar Data Preservation Notice
3. Section 63 BSA 2023 Electronic Evidence Certificate Draft (with SHA-256 hashes)

All generated notices enter status='PENDING_APPROVAL' to enforce Human-in-the-Loop
(HITL) investigating officer sign-off before external dispatch.
"""

from __future__ import annotations

from typing import Any

from core.db import utc_now


def run_report_drafting(
    case_id: str,
    case_data: dict[str, Any],
    triage: dict[str, Any],
    osint: dict[str, Any],
    money: dict[str, Any],
    forensics: dict[str, Any],
    legal: dict[str, Any],
) -> dict[str, Any]:
    now = utc_now()
    notices: list[dict[str, Any]] = []
    district = case_data.get("district", "Chennai")
    crime_type = triage["crime_type"]
    loss_amt = triage["loss_amount"]
    sections_str = ", ".join(f"{s['statute']} {s['section']}" for s in legal["legal_sections"][:4])

    # 1. Bank / NPCI Freeze Notice (if transactions or financial entities exist)
    freeze_targets = money.get("freeze_targets") or []
    upi_bank_entities = [
        e["value"] for e in osint["entities"] if e["entity_type"] in ("UPI_ID", "BANK_ACCOUNT", "IFSC")
    ]
    if freeze_targets or upi_bank_entities:
        lines = []
        for ft in freeze_targets:
            lines.append(
                f"  - Account/Wallet: {ft['account']} | Entity: {ft['bank_or_vasp']} | "
                f"Hop Layer: L{ft['hop_layer']} | Amount: INR {ft['amount_inr']:,.2f} | Flag: {ft['reason']}"
            )
        if not lines:
            for val in upi_bank_entities[:6]:
                lines.append(f"  - Suspected Beneficiary Identifier: {val}")
        target_block = "\n".join(lines)
        notices.append(
            {
                "id": f"NTC-{case_id}-BNK",
                "case_id": case_id,
                "notice_type": "BANK_FREEZE_KYC",
                "legal_provision": "Section 94 & Section 106, BNSS 2023",
                "recipient": "Nodal Officer — Concerned Bank(s) / NPCI / Payment Aggregator",
                "subject": f"URGENT: Requisition for KYC, Account Statement & Lien/Debit Freeze — Case {case_id} ({district})",
                "body": (
                    f"OFFICE OF THE CYBER CRIME WING, TAMIL NADU POLICE ({district.upper()} UNIT)\n"
                    f"Notice Ref: {case_id}/BNSS-94/2026    |    Date (UTC): {now}\n"
                    f"Classification: {'CRITICAL — GOLDEN HOUR' if triage['golden_hour'] else triage['severity']}\n"
                    f"Applicable Laws: {sections_str}\n\n"
                    f"To,\nThe Nodal Officer (Law Enforcement Liaison),\n\n"
                    f"Sir/Madam,\n"
                    f"In connection with the investigation of cybercrime complaint {case_id} involving "
                    f"{crime_type} with reported financial loss of INR {loss_amt:,.2f}, the following "
                    f"beneficiary / mule accounts have been flagged by automated fund-flow tracing:\n\n"
                    f"{target_block}\n\n"
                    f"Under Section 94 and Section 106 of the Bharatiya Nagarik Suraksha Sanhita (BNSS), 2023, "
                    f"you are hereby requested to furnish within 24 hours:\n"
                    f"  1. Complete Account Opening Form (AOF), verified KYC, PAN/Aadhaar masking reference, and registered mobile/email.\n"
                    f"  2. Complete bank/UPI statement including IP logs, device IDs, and onward beneficiary UTR trails.\n"
                    f"  3. Immediate preservation & debit-freeze/lien mark on disputed proceeds pending court orders.\n\n"
                    f"Syndicate Cross-Case Note: "
                    f"{'Linked with ' + ', '.join(osint['linked_case_ids']) if osint['linked_case_ids'] else 'No prior cross-case links at draft time.'}\n\n"
                    f"[DRAFT — REQUIRES INVESTIGATING OFFICER APPROVAL & SIGNATURE BEFORE DISPATCH]\n"
                    f"Investigating Officer, Cyber Crime Wing, Tamil Nadu Police"
                ),
                "status": "PENDING_APPROVAL",
                "created_at": now,
            }
        )

    # 2. Telecom / ISP / Domain Registrar Notice
    telecom_iocs = [
        e for e in osint["entities"] if e["entity_type"] in ("PHONE", "IP_ADDRESS", "URL", "TELEGRAM")
    ]
    if telecom_iocs:
        ioc_lines = "\n".join(
            f"  - [{e['entity_type']}] {e['value']} (Risk Score: {e['risk_score']}/100)"
            for e in telecom_iocs[:10]
        )
        notices.append(
            {
                "id": f"NTC-{case_id}-TSP",
                "case_id": case_id,
                "notice_type": "TELECOM_ISP_LOG",
                "legal_provision": "Section 94, BNSS 2023",
                "recipient": "Nodal Officer — Telecom Service Provider / ISP / Domain Registrar",
                "subject": f"Requisition for CAF, CDR/IPDR & Hosting Preservation — Case {case_id}",
                "body": (
                    f"OFFICE OF THE CYBER CRIME WING, TAMIL NADU POLICE ({district.upper()} UNIT)\n"
                    f"Notice Ref: {case_id}/TSP-94/2026    |    Date (UTC): {now}\n"
                    f"Applicable Laws: {sections_str}\n\n"
                    f"To,\nThe Nodal Officer (LEA Cell — TSP / ISP / Hosting Provider),\n\n"
                    f"Sir/Madam,\n"
                    f"During the investigation of {crime_type} ({case_id}), the following digital indicators "
                    f"were extracted and verified by forensic triage:\n\n"
                    f"{ioc_lines}\n\n"
                    f"You are requested under Section 94 BNSS 2023 to preserve and furnish:\n"
                    f"  1. Subscriber CAF / eKYC details, activation POS/agent ID, and linked IMEI history.\n"
                    f"  2. CDR / IPDR / NAT logs (with source port & UTC timestamps) for the incident window.\n"
                    f"  3. For flagged URLs/domains: WHOIS history, payment method of registrant, and emergency suspension review.\n\n"
                    f"[DRAFT — REQUIRES INVESTIGATING OFFICER APPROVAL & SIGNATURE BEFORE DISPATCH]\n"
                    f"Investigating Officer, Cyber Crime Wing, Tamil Nadu Police"
                ),
                "status": "PENDING_APPROVAL",
                "created_at": now,
            }
        )

    # 3. Section 63 BSA 2023 Electronic Evidence Certificate Draft
    ev_lines = "\n".join(
        f"  {idx}. [{ev['id']}] {ev['label']}\n"
        f"     Type: {ev['artifact_type']} | Sealed: {ev['sealed_at']}\n"
        f"     SHA-256: {ev['sha256_hash']}"
        for idx, ev in enumerate(forensics["evidence_items"], start=1)
    )
    notices.append(
        {
            "id": f"NTC-{case_id}-BSA",
            "case_id": case_id,
            "notice_type": "BSA_SEC63_CERTIFICATE",
            "legal_provision": "Section 63(4), Bharatiya Sakshya Adhiniyam (BSA), 2023",
            "recipient": "Case File / Honourable Judicial Magistrate Court (Cyber Crime Jurisdiction)",
            "subject": f"Certificate of Electronic Evidence Integrity — Case {case_id}",
            "body": (
                f"CERTIFICATE UNDER SECTION 63(4) OF THE BHARATIYA SAKSHYA ADHINIYAM, 2023\n"
                f"Case ID: {case_id}    |    District: {district}    |    Generated (UTC): {now}\n"
                f"Offence Category: {crime_type}\n\n"
                f"I hereby certify that the electronic records itemized below were acquired in the "
                f"ordinary course of cybercrime investigation using KAVALAN-AI Forensics Engine, "
                f"operating properly without tampering, and cryptographically hashed using SHA-256:\n\n"
                f"{ev_lines}\n\n"
                f"Chain-of-Custody Integrity Note:\n"
                f"All artifacts are linked to a tamper-evident SHA-256 hash-chained audit ledger.\n\n"
                f"PART A (Custodian Declaration) & PART B (Expert Hash Verification):\n"
                f"[PENDING OFFICER / FORENSIC EXPERT VERIFICATION & DIGITAL SIGNATURE]\n"
            ),
            "status": "PENDING_APPROVAL",
            "created_at": now,
        }
    )

    summary = (
        f"{triage['severity']} priority {crime_type} case ({district}) with reported loss "
        f"of INR {loss_amt:,.0f}. Extracted {len(osint['entities'])} IoCs and sealed "
        f"{len(forensics['evidence_items'])} BSA-ready artifacts. "
        + (
            f"Syndicate alert: linked to {', '.join(osint['linked_case_ids'])} "
            f"({', '.join(osint['clusters_detected']) or 'shared infrastructure'}). "
            if osint["syndicate_alert"]
            else "No cross-case syndicate overlap detected yet. "
        )
        + f"Drafted {len(notices)} legal notices awaiting officer HITL sign-off."
    )

    thought = (
        f"Generated {len(notices)} draft legal documents (BNSS Sec 94/106 notices + BSA Sec 63 certificate). "
        "Queued under PENDING_APPROVAL for mandatory human investigating officer review."
    )

    return {
        "agent": "Report & Notice Agent",
        "notices": notices,
        "summary": summary,
        "confidence": 0.95,
        "thought": thought,
    }
