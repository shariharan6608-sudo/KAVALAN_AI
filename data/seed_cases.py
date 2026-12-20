"""Seed realistic synthetic Tamil Nadu cybercrime cases and Threat Intel DB.

All phone numbers (+91-90000-00xxx), IP addresses (RFC 5737 documentation ranges
192.0.2.x / 198.51.100.x / 203.0.113.x), accounts, UPI handles, and domains are
strictly synthetic placeholders for hackathon demonstration.
"""

from __future__ import annotations

import json
from typing import Any

from agents.orchestrator import run_investigation
from core.db import append_audit, get_conn, utc_now

SEED_THREAT_INTEL: list[dict[str, Any]] = [
    {
        "entity_type": "UPI_ID",
        "normalized_value": "kavin.ent@okaxis",
        "label": "Known Layer-2 Mule Consolidation Handle",
        "syndicate_cluster": "DELTA-MULE-RING-TN",
        "risk_score": 96,
        "source": "TNCCW Synthetic NCRP Watchlist",
        "notes": "Aggregates fraud proceeds across Chennai, Madurai, and Trichy task/digital-arrest complaints.",
    },
    {
        "entity_type": "PHONE",
        "normalized_value": "9000000109",
        "label": "Syndicate VoIP/SIM Handler",
        "syndicate_cluster": "DELTA-MULE-RING-TN",
        "risk_score": 94,
        "source": "TNCCW Synthetic Watchlist",
        "notes": "Linked to multiple mule Telegram onboarding channels.",
    },
    {
        "entity_type": "IP_ADDRESS",
        "normalized_value": "198.51.100.42",
        "label": "Bulletproof Phishing Reverse-Proxy IP (RFC 5737 Test)",
        "syndicate_cluster": "TNEB-KYC-PHISH-KIT",
        "risk_score": 95,
        "source": "CERT-In Style Synthetic Feed",
        "notes": "Observed hosting lookalike TNEB and SBI YONO credential harvesters.",
    },
    {
        "entity_type": "CRYPTO_WALLET",
        "normalized_value": "TRX-9XMULECLUSTER77",
        "label": "Flagged P2P USDT Cash-Out Wallet",
        "syndicate_cluster": "DELTA-MULE-RING-TN",
        "risk_score": 98,
        "source": "FIU-IND Style Synthetic Feed",
        "notes": "High-velocity off-ramp wallet receiving layered UPI proceeds converted via P2P desks.",
    },
    {
        "entity_type": "DOMAIN",
        "normalized_value": "tneb-ebill-kyc-update.xyz",
        "label": "Impersonated Utility Billing Phishing Domain",
        "syndicate_cluster": "TNEB-KYC-PHISH-KIT",
        "risk_score": 93,
        "source": "TNCCW Synthetic Takedown DB",
        "notes": "Distributes credential capture pages and SMS-stealing APK lures.",
    },
]

SEED_CASES: list[dict[str, Any]] = [
    {
        "id": "TNCCW-2026-0101",
        "title": "Telegram VIP Stock Investment Scam (Golden Hour)",
        "district": "Chennai",
        "complainant_alias": "Citizen-CHN-101",
        "channel": "1930 Helpline / NCRP",
        "loss_amount": 485000,
        "golden_hour": True,
        "raw_narrative": (
            "Today morning (2 hours ago), complainant reported losing Rs. 4,85,000 in a Telegram VIP "
            "investment & IPO trading group (t.me/tn_vip_alpha_demo). Suspect contacted from +91-90000-00109 "
            "promising 300% guaranteed profit and forced multiple UPI deposits to vijay.trades88@ybl and "
            "kavin.ent@okaxis. Withdrawal was blocked demanding extra tax. UTR 435512908812 confirmed. "
            "Fake dashboard URL shared: http://alpha-ipo-profit-claim.top/login. Urgent 1930 Golden Hour lien requested."
        ),
        "evidence_urls": ["http://alpha-ipo-profit-claim.top/login"],
        "evidence_email_headers": "",
        "evidence_transactions": [
            {
                "tx_ref": "UTR435512908812",
                "hop_layer": 1,
                "from_account": "VICTIM-CHN-ICICI",
                "to_account": "vijay.trades88@ybl",
                "amount": 285000,
                "rail": "UPI",
                "bank_or_vasp": "Yes Bank (Demo)",
                "timestamp": "2026-12-20T04:15:00Z",
            },
            {
                "tx_ref": "UTR435512908944",
                "hop_layer": 1,
                "from_account": "VICTIM-CHN-ICICI",
                "to_account": "vijay.trades88@ybl",
                "amount": 200000,
                "rail": "UPI",
                "bank_or_vasp": "Yes Bank (Demo)",
                "timestamp": "2026-12-20T04:32:00Z",
            },
            {
                "tx_ref": "IMPS9912044551",
                "hop_layer": 2,
                "from_account": "vijay.trades88@ybl",
                "to_account": "kavin.ent@okaxis",
                "amount": 470000,
                "rail": "IMPS",
                "bank_or_vasp": "Axis Bank (Demo)",
                "timestamp": "2026-12-20T04:41:00Z",
            },
            {
                "tx_ref": "P2PUSDT7788001",
                "hop_layer": 3,
                "from_account": "kavin.ent@okaxis",
                "to_account": "TRX-9xMuleCluster77",
                "amount": 445000,
                "rail": "CRYPTO_USDT_P2P",
                "bank_or_vasp": "Unverified P2P Desk (Demo)",
                "timestamp": "2026-12-20T05:05:00Z",
            },
        ],
    },
    {
        "id": "TNCCW-2026-0102",
        "title": "TNEB Electricity Bill Disconnection Phishing & APK Drop",
        "district": "Coimbatore",
        "complainant_alias": "Citizen-CBE-204",
        "channel": "Cyber Crime Station Portal",
        "loss_amount": 162000,
        "golden_hour": True,
        "raw_narrative": (
            "Complainant received SMS and spoofed email today warning power cut tonight unless electricity "
            "bill KYC is updated within 1 hour. Clicked http://tneb-ebill-kyc-update.xyz/pay/tneb-update.apk "
            "and entered card OTP. Rs. 1,62,000 debited immediately via IMPS to account 987654320112 "
            "(IFSC SBIN0009999). Originating server traced to 198.51.100.42. Caller used +91-90000-00215."
        ),
        "evidence_urls": ["http://tneb-ebill-kyc-update.xyz/pay/tneb-update.apk"],
        "evidence_email_headers": (
            "From: TNEB Billing Alert <alert@tneb-ebill-kyc-update.xyz>\n"
            "Reply-To: support@fast-collect-demo.click\n"
            "Return-Path: <bounce@mailer-demo.top>\n"
            "Subject: URGENT: Power Disconnection Notice - Update KYC Immediately\n"
            "Authentication-Results: mx.demo.local; spf=fail; dkim=fail; dmarc=fail\n"
            "X-Originating-IP: 198.51.100.42\n"
            "Received: from relay.phish.test (198.51.100.42) by mx.demo.local\n"
        ),
        "evidence_transactions": [
            {
                "tx_ref": "IMPS20261220112",
                "hop_layer": 1,
                "from_account": "VICTIM-CBE-SBI",
                "to_account": "987654320112",
                "amount": 162000,
                "rail": "IMPS",
                "bank_or_vasp": "State Bank Demo Branch",
                "timestamp": "2026-12-20T03:20:00Z",
            },
            {
                "tx_ref": "UPI20261220881",
                "hop_layer": 2,
                "from_account": "987654320112",
                "to_account": "kavin.ent@okaxis",
                "amount": 150000,
                "rail": "UPI",
                "bank_or_vasp": "Axis Bank (Demo)",
                "timestamp": "2026-12-20T03:29:00Z",
            },
        ],
    },
    {
        "id": "TNCCW-2026-0103",
        "title": "Digital Arrest Video Call Extortion (Fake CBI Officer)",
        "district": "Madurai",
        "complainant_alias": "Citizen-MDU-311",
        "channel": "District Cyber Crime Wing",
        "loss_amount": 1240000,
        "golden_hour": False,
        "raw_narrative": (
            "Senior citizen coerced on Skype video call by impersonator posing as CBI / TRAI officer "
            "claiming Aadhaar was linked to a parcel containing drugs and issued fake Supreme Court arrest warrant. "
            "Victim kept under 'digital arrest' for 6 hours and forced to transfer Rs. 12,40,000 via RTGS "
            "to account 987654321001 (IFSC HDFC0009998). Contact number +91-90000-00109 later directed "
            "verification fees to kavin.ent@okaxis. Suspect email: clearance@cbi-verify-demo.online."
        ),
        "evidence_urls": ["https://cbi-verify-demo.online/warrant"],
        "evidence_email_headers": (
            "From: CBI Cyber Clearance <clearance@cbi-verify-demo.online>\n"
            "Reply-To: verify-desk@fastmail-demo.xyz\n"
            "Return-Path: <noreply@cbi-verify-demo.online>\n"
            "Subject: Non-Bailable Digital Warrant Ref #9921\n"
            "Authentication-Results: mx.demo.local; spf=softfail; dkim=missing; dmarc=fail\n"
            "X-Originating-IP: 203.0.113.17\n"
        ),
        "evidence_transactions": [
            {
                "tx_ref": "RTGS7712009988",
                "hop_layer": 1,
                "from_account": "VICTIM-MDU-HDFC",
                "to_account": "987654321001",
                "amount": 1240000,
                "rail": "RTGS",
                "bank_or_vasp": "HDFC Demo Nodal",
                "timestamp": "2026-12-18T11:40:00Z",
            },
            {
                "tx_ref": "NEFT7712010200",
                "hop_layer": 2,
                "from_account": "987654321001",
                "to_account": "kavin.ent@okaxis",
                "amount": 840000,
                "rail": "NEFT",
                "bank_or_vasp": "Axis Bank (Demo)",
                "timestamp": "2026-12-18T12:18:00Z",
            },
            {
                "tx_ref": "P2PUSDT7712991",
                "hop_layer": 3,
                "from_account": "kavin.ent@okaxis",
                "to_account": "TRX-9xMuleCluster77",
                "amount": 810000,
                "rail": "CRYPTO_USDT_P2P",
                "bank_or_vasp": "Unverified P2P Desk (Demo)",
                "timestamp": "2026-12-18T13:02:00Z",
            },
        ],
    },
    {
        "id": "TNCCW-2026-0104",
        "title": "Tanglish Complaint: WhatsApp Hotel Review Task Scam",
        "district": "Trichy",
        "complainant_alias": "Citizen-TRY-409",
        "channel": "1930 Helpline / NCRP",
        "loss_amount": 92000,
        "golden_hour": True,
        "raw_narrative": (
            "Enakku WhatsApp la oru part time job vela vaaipu message vanthuchu. "
            "Google hotel review task mudicha commission laabam varum nu solli Telegram @hr_task_TN_demo "
            "la add pannanga. First Rs. 1,500 katti profit vanthuchu, apram prepaid task ku Rs. 92,000 "
            "panam anupinen via GPay to vijay.trades88@ybl. Ipo dhaan theriyuthu emathitanga, "
            "panam poiduchu. Avanga phone number +91-90000-00304. Urgent ahh freeze panna help pannunga."
        ),
        "evidence_urls": [],
        "evidence_email_headers": "",
        "evidence_transactions": [
            {
                "tx_ref": "UPI99081234561",
                "hop_layer": 1,
                "from_account": "VICTIM-TRY-IB",
                "to_account": "vijay.trades88@ybl",
                "amount": 92000,
                "rail": "UPI",
                "bank_or_vasp": "Yes Bank (Demo)",
                "timestamp": "2026-12-20T02:45:00Z",
            }
        ],
    },
    {
        "id": "TNCCW-2026-0105",
        "title": "SBI YONO KYC Phishing Portal & Duplicate SIM Alert",
        "district": "Salem",
        "complainant_alias": "Citizen-SLM-512",
        "channel": "Cyber Crime Station Portal",
        "loss_amount": 215000,
        "golden_hour": False,
        "raw_narrative": (
            "Victim received fake SBI YONO KYC suspension SMS containing http://sbi-yono-kyc-verify-now.xyz/login. "
            "Within 2 hours mobile showed no signal (suspected duplicate SIM swap) and Rs. 2,15,000 was transferred "
            "using stolen OTP. Hosting IP matches 198.51.100.42. Funds moved to mule account 987654320112 "
            "with IFSC SBIN0009999. Suspect used callback number +91-90000-00215."
        ),
        "evidence_urls": ["http://sbi-yono-kyc-verify-now.xyz/login"],
        "evidence_email_headers": "",
        "evidence_transactions": [
            {
                "tx_ref": "IMPS5500998811",
                "hop_layer": 1,
                "from_account": "VICTIM-SLM-SBI",
                "to_account": "987654320112",
                "amount": 215000,
                "rail": "IMPS",
                "bank_or_vasp": "State Bank Demo Branch",
                "timestamp": "2026-12-19T14:22:00Z",
            }
        ],
    },
]


def seed_database_if_empty(force: bool = False) -> bool:
    conn = get_conn()
    try:
        count = conn.execute("SELECT COUNT(*) AS c FROM cases").fetchone()["c"]
        if count > 0 and not force:
            return False

        if force:
            conn.executescript(
                """
                DELETE FROM agent_traces;
                DELETE FROM notices;
                DELETE FROM evidence_items;
                DELETE FROM transactions;
                DELETE FROM entities;
                DELETE FROM cases;
                DELETE FROM threat_intel;
                DELETE FROM audit_log;
                """
            )
            conn.commit()

        for ti in SEED_THREAT_INTEL:
            conn.execute(
                """
                INSERT OR IGNORE INTO threat_intel
                (entity_type, normalized_value, label, syndicate_cluster, risk_score, source, notes)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    ti["entity_type"],
                    ti["normalized_value"],
                    ti["label"],
                    ti["syndicate_cluster"],
                    ti["risk_score"],
                    ti["source"],
                    ti["notes"],
                ),
            )

        now = utc_now()
        for c in SEED_CASES:
            conn.execute(
                """
                INSERT OR REPLACE INTO cases
                (id, title, district, complainant_alias, channel, loss_amount, golden_hour,
                 raw_narrative, evidence_email_headers, evidence_urls, evidence_transactions,
                 status, created_at, updated_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'OPEN', ?, ?)
                """,
                (
                    c["id"],
                    c["title"],
                    c["district"],
                    c["complainant_alias"],
                    c["channel"],
                    c["loss_amount"],
                    1 if c["golden_hour"] else 0,
                    c["raw_narrative"],
                    c["evidence_email_headers"],
                    json.dumps(c["evidence_urls"]),
                    json.dumps(c["evidence_transactions"]),
                    now,
                    now,
                ),
            )
        conn.commit()
    finally:
        conn.close()

    append_audit("SYSTEM", "SEED_INITIALIZED", "Loaded 5 synthetic Tamil Nadu cybercrime cases & Threat Intel DB.")

    # Pass 1: Extract & persist all cases
    for c in SEED_CASES:
        run_investigation(c["id"], c)

    # Pass 2: Re-correlate earlier cases so bidirectional cross-case syndicate links are populated
    for c in SEED_CASES:
        run_investigation(c["id"], c)

    # Pre-approve one notice in case 0103 so judges see both APPROVED & PENDING states
    conn = get_conn()
    try:
        conn.execute(
            """
            UPDATE notices
            SET status = 'APPROVED', approved_by = 'Insp. Demo Officer (TNCCW)', approved_at = ?
            WHERE id = 'NTC-TNCCW-2026-0103-BSA'
            """,
            (utc_now(),),
        )
        conn.commit()
    finally:
        conn.close()
    append_audit(
        "Insp. Demo Officer (TNCCW)",
        "NOTICE_APPROVED",
        "Approved Section 63 BSA Certificate draft for Case TNCCW-2026-0103.",
        case_id="TNCCW-2026-0103",
    )
    return True
