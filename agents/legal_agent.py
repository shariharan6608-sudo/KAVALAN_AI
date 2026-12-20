"""Agent 5: Legal & Statutory Mapping Agent.

Maps identified cybercrime modus operandi to BNS 2023, IT Act 2000, BNSS 2023,
and BSA 2023 provisions, and builds an officer-actionable investigation checklist.
"""

from __future__ import annotations

from typing import Any

from core.legal_kb import get_legal_sections


def run_legal_mapping(
    crime_type: str,
    golden_hour: bool,
    syndicate_alert: bool,
    has_crypto: bool,
    has_phishing: bool,
) -> dict[str, Any]:
    sections = list(get_legal_sections(crime_type))

    if syndicate_alert:
        sections.append(
            {
                "statute": "BNS 2023",
                "section": "Section 111 / Section 61(2)",
                "title": "Organised crime / Criminal conspiracy",
                "relevance": "Cross-case IoC overlap indicates coordinated multi-district cybercrime syndicate.",
            }
        )

    actions: list[str] = []
    if golden_hour:
        actions.append("URGENT (Golden Hour): Raise 1930 / NCRP Citizen Financial Cyber Fraud hold request immediately.")
    actions.append("Approve and dispatch Section 94 BNSS notice to receiving Bank/NPCI nodal officers for KYC & account freeze.")
    if has_crypto:
        actions.append("Issue VASP / FIU-IND preservation notice to trace crypto P2P off-ramp wallet KYC & IP logs.")
    if has_phishing:
        actions.append("Submit phishing domain/APK takedown request to CERT-In / I4C / domain registrar & preserve WHOIS.")
    actions.append("Obtain Telecom CDR / IPDR / CAF records for suspect phone numbers and originating IPs.")
    actions.append("Execute Section 63 BSA 2023 electronic evidence certificate with sealed SHA-256 hashes before charge-sheet.")
    if syndicate_alert:
        actions.append("Flag case to Tamil Nadu Cyber Crime Wing State Coordination Cell for joint syndicate consolidation.")

    thought = (
        f"Mapped '{crime_type}' to {len(sections)} applicable statutory provisions "
        f"(BNS 2023, IT Act 2000, BNSS 2023, BSA 2023). "
        f"Prepared {len(actions)} prioritized investigative action items."
    )

    return {
        "agent": "Legal Mapping Agent",
        "legal_sections": sections,
        "recommended_actions": actions,
        "confidence": 0.94,
        "thought": thought,
    }
