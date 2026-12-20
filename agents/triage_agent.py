"""Agent 1: Intake & Triage Agent.

Handles English, Tamil script, and Tanglish (Tamil written in Latin script)
complaints. Classifies crime category, detects Golden Hour urgency, extracts
structured Indicators of Compromise (IoCs), and calculates case priority.
"""

from __future__ import annotations

import re
from typing import Any

# Multilingual keyword signals (English + Tanglish + Tamil script)
CRIME_SIGNATURES: dict[str, list[str]] = {
    "Digital Arrest / Impersonation": [
        "digital arrest", "cbi", "ed officer", "customs", "parcel", "drugs",
        "video call", "skype", "arrest warrant", "money laundering", "supreme court",
        "trai", "fake police", "police officer", "cyber police", "clearance",
        "arrest pannuvom", "warrant", "கைது", "காவல்", "சிபிஐ",
    ],
    "Phishing / APK Malware": [
        "tneb", "ebill", "electricity bill", "power cut", "apk", "kyc update",
        "pan update", "yono", "sbi", "hdfc", "icici", "otp", "phishing",
        "link click", "sms link", "malware", "remote access", "anydesk", "quicksupport",
        "screen share", "current bill", "cut aagidum", "மின் கட்டணம்", "லிங்க்",
    ],
    "Job / Task Scam": [
        "part time", "part-time", "job scam", "google review", "hotel review",
        "youtube like", "task", "prepaid task", "commission", "work from home",
        "hr manager", "salary", "vela vaaipu", "velai", "task mudicha", "வேலை",
    ],
    "SIM Swap / Account Takeover": [
        "sim swap", "no signal", "duplicate sim", "sim deactivated", "network gone",
        "account hacked", "password changed", "unauthorized login", "2fa bypass",
        "esim", "sim block", "signal varala",
    ],
    "UPI / Investment Fraud": [
        "upi", "investment", "trading", "crypto", "usdt", "stock tip", "telegram",
        "double money", "profit", "withdrawal blocked", "vip group", "ipo",
        "ponzi", "gpay", "phonepe", "paytm", "imps", "neft", "rtgs",
        "panam poiduchu", "panam anupinen", "emathitanga", "laabam", "பணம்", "மோசடி",
    ],
}

TANGLISH_MARKERS = {
    "panam", "poiduchu", "anupinen", "emathitanga", "velai", "laabam", "solli",
    "iruku", "aagidum", "pannanga", "vanthuchu", "katti", "enna", "enga",
    "varala", "mudicha", "adichitanga", "ku", "la", "nu", "oru", "enakku",
    "avanga", "number", "pesinanga", "moolama", "anupunga",
}

GOLDEN_HOUR_MARKERS = [
    "just now", "today morning", "last 2 hours", "2 hours ago", "1 hour ago",
    "30 min", "minutes ago", "ipo dhaan", "inniku", "ippo", "golden hour",
    "urgent 1930", "immediately", "freeze panna", "இன்று", "உடனே",
]


def detect_language(text: str) -> str:
    if re.search(r"[\u0B80-\u0BFF]", text):
        return "ta+en (Tamil Mixed)"
    tokens = set(re.findall(r"[a-zA-Z]+", text.lower()))
    overlap = len(tokens & TANGLISH_MARKERS)
    if overlap >= 2:
        return "ta-Latn (Tanglish + EN)"
    return "en (English)"


def extract_amount_inr(text: str) -> float:
    patterns = [
        r"(?:₹|rs\.?|inr)\s*([\d,]+(?:\.\d{1,2})?)\s*(lakh|lakhs|lac|lacs|crore|crores|cr|k)?",
        r"([\d,]+(?:\.\d{1,2})?)\s*(lakh|lakhs|lac|lacs|crore|crores|cr)\b",
    ]
    max_val = 0.0
    for pat in patterns:
        for m in re.finditer(pat, text, re.IGNORECASE):
            raw_num = m.group(1).replace(",", "")
            try:
                val = float(raw_num)
            except ValueError:
                continue
            unit = (m.group(2) or "").lower()
            if unit in ("lakh", "lakhs", "lac", "lacs"):
                val *= 100000
            elif unit in ("crore", "crores", "cr"):
                val *= 10000000
            elif unit == "k":
                val *= 1000
            if val > max_val:
                max_val = val
    return round(max_val, 2)


def extract_entities(
    text: str,
    extra_urls: list[str] | None = None,
    email_headers: str = "",
    transactions: list[dict[str, Any]] | None = None,
) -> list[dict[str, Any]]:
    combined = "\n".join([text, " ".join(extra_urls or []), email_headers or ""])
    found: dict[tuple[str, str], dict[str, Any]] = {}

    def add(etype: str, val: str, role: str = "indicator", risk: int = 45) -> None:
        clean = val.strip().rstrip(".,;)>]\"'")
        if not clean:
            return
        norm = clean.lower()
        if etype == "PHONE":
            digits = re.sub(r"\D", "", clean)
            if len(digits) < 10:
                return
            norm = digits[-10:]
        elif etype == "URL":
            norm = re.sub(r"^https?://", "", norm).rstrip("/")
        elif etype in ("BANK_ACCOUNT", "IFSC", "CRYPTO_WALLET", "UTR"):
            norm = clean.upper().replace(" ", "")
        key = (etype, norm)
        if key not in found:
            found[key] = {
                "entity_type": etype,
                "value": clean,
                "normalized_value": norm,
                "role": role,
                "risk_score": risk,
            }

    # 1. URLs
    for m in re.finditer(r"https?://[^\s<>\"']+", combined, re.IGNORECASE):
        add("URL", m.group(0), role="phishing_or_lure_url", risk=70)
    for u in extra_urls or []:
        if u.strip():
            add("URL", u.strip(), role="submitted_url", risk=72)

    # 2. Emails vs UPI IDs carefully
    email_spans: set[str] = set()
    for m in re.finditer(r"\b[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}\b", combined):
        ev = m.group(0)
        email_spans.add(ev.lower())
        add("EMAIL", ev, role="sender_or_contact", risk=55)

    # UPI handles typically lack a dot after @ (e.g., @ybl, @okaxis, @oksbi, @ibl, @paytm, @okhdfcbank)
    upi_suffixes = r"(?:ybl|okaxis|oksbi|okhdfcbank|okicici|ibl|axl|paytm|upi|apl|fbl|kotak|icici|sbi|hdfcbank|pingpay|indus|airtel)"
    for m in re.finditer(rf"\b[a-zA-Z0-9._-]{{2,45}}@{upi_suffixes}\b", combined, re.IGNORECASE):
        uv = m.group(0)
        if uv.lower() not in email_spans:
            add("UPI_ID", uv, role="suspect_payment_handle", risk=75)

    # 3. Phone numbers (strict digit boundaries so 12-digit bank accounts/UTRs are never sliced)
    for m in re.finditer(r"(?<!\d)(?:\+91[\s-]?)?[6-9]\d{4}[\s-]?\d{5}(?!\d)", combined):
        add("PHONE", m.group(0), role="suspect_contact", risk=60)
    for m in re.finditer(r"(?<!\d)\+91[\s-]?\d{5}[\s-]?\d{5}(?!\d)", combined):
        add("PHONE", m.group(0), role="suspect_contact", risk=60)

    # 4. IFSC codes
    for m in re.finditer(r"\b[A-Z]{4}0[A-Z0-9]{6}\b", combined):
        add("IFSC", m.group(0), role="branch_identifier", risk=40)

    # 5. Bank account numbers (labeled or explicit)
    for m in re.finditer(r"(?:a/c|acct|account|acc\.?\s*no\.?)[\s:#-]*([0-9]{9,18})\b", combined, re.IGNORECASE):
        add("BANK_ACCOUNT", m.group(1), role="mule_bank_account", risk=78)

    # 6. UTR / Transaction reference
    for m in re.finditer(r"(?:utr|rrn|ref\.?\s*no\.?|txn\.?\s*id)[\s:#-]*([A-Za-z0-9]{8,24})\b", combined, re.IGNORECASE):
        add("UTR", m.group(1), role="payment_trace", risk=50)

    # 7. IPv4 addresses (excluding common version strings / loopback)
    for m in re.finditer(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", combined):
        ip = m.group(0)
        parts = [int(p) for p in ip.split(".")]
        if all(0 <= p <= 255 for p in parts) and not ip.startswith(("127.", "0.")):
            add("IP_ADDRESS", ip, role="network_origin", risk=68)

    # 8. Crypto wallets (TRC-20 / custom TRX- / BTC / ETH)
    for m in re.finditer(r"\b(?:0x[a-fA-F0-9]{40}|TRX-[A-Za-z0-9]{6,24}|T[A-Za-z1-9]{25,33})\b", combined):
        add("CRYPTO_WALLET", m.group(0), role="crypto_exit_wallet", risk=88)

    # 9. Telegram handles
    for m in re.finditer(r"(?:t\.me/|telegram[\s:@]+)([a-zA-Z0-9_]{4,32})", combined, re.IGNORECASE):
        add("TELEGRAM", f"@{m.group(1)}", role="command_channel", risk=72)

    # 10. Entities from structured transaction records
    for tx in transactions or []:
        to_acc = str(tx.get("to_account", "")).strip()
        if "@" in to_acc:
            add("UPI_ID", to_acc, role=f"hop_{tx.get('hop_layer', 1)}_receiver", risk=82)
        elif to_acc.startswith(("TRX-", "0x")):
            add("CRYPTO_WALLET", to_acc, role=f"hop_{tx.get('hop_layer', 1)}_vasp_exit", risk=90)
        elif re.fullmatch(r"\d{9,18}", to_acc):
            add("BANK_ACCOUNT", to_acc, role=f"hop_{tx.get('hop_layer', 1)}_mule_account", risk=85)
        tx_ref = str(tx.get("tx_ref", "")).strip()
        if tx_ref:
            add("UTR", tx_ref, role="transaction_ref", risk=45)

    return list(found.values())


def run_triage(case_data: dict[str, Any]) -> dict[str, Any]:
    narrative = case_data.get("raw_narrative", "")
    title = case_data.get("title", "")
    combined = f"{title}\n{narrative}"
    lower = combined.lower()

    language = detect_language(combined)

    scores: dict[str, int] = {}
    matched_keywords: dict[str, list[str]] = {}
    for ctype, kws in CRIME_SIGNATURES.items():
        hits = [kw for kw in kws if kw in lower]
        # Specific modus operandi outweighs generic payment-rail words
        weight = 2 if ctype in ("Digital Arrest / Impersonation", "Job / Task Scam", "SIM Swap / Account Takeover") else 1
        scores[ctype] = len(hits) * weight
        matched_keywords[ctype] = hits

    best_type = max(scores, key=lambda k: scores[k])
    if scores[best_type] == 0:
        best_type = case_data.get("crime_type") or "UPI / Investment Fraud"

    extracted_loss = extract_amount_inr(combined)
    loss_amount = float(case_data.get("loss_amount") or 0) or extracted_loss

    is_golden = bool(case_data.get("golden_hour")) or any(m in lower for m in GOLDEN_HOUR_MARKERS)

    # Compute priority score (0-100)
    priority = 38
    if loss_amount >= 1000000:
        priority += 32
    elif loss_amount >= 200000:
        priority += 24
    elif loss_amount >= 50000:
        priority += 16
    elif loss_amount > 0:
        priority += 8

    if is_golden:
        priority += 18
    if best_type in ("Digital Arrest / Impersonation", "Phishing / APK Malware"):
        priority += 10
    priority = min(99, priority)

    severity = (
        "CRITICAL" if priority >= 82 else ("HIGH" if priority >= 65 else ("MEDIUM" if priority >= 45 else "LOW"))
    )

    entities = extract_entities(
        narrative,
        extra_urls=case_data.get("evidence_urls") or [],
        email_headers=case_data.get("evidence_email_headers") or "",
        transactions=case_data.get("evidence_transactions") or [],
    )

    confidence = min(0.98, 0.72 + 0.05 * min(scores.get(best_type, 1), 5))
    return {
        "agent": "Intake & Triage Agent",
        "crime_type": best_type,
        "language_detected": language,
        "loss_amount": loss_amount,
        "golden_hour": is_golden,
        "priority_score": priority,
        "severity": severity,
        "matched_signals": matched_keywords.get(best_type, [])[:6],
        "entities": entities,
        "confidence": round(confidence, 2),
        "thought": (
            f"Detected {language} complaint. Classified as '{best_type}' "
            f"(signals: {', '.join(matched_keywords.get(best_type, [])[:4]) or 'contextual'}). "
            f"Estimated loss: ₹{loss_amount:,.0f}. Golden Hour: {'ACTIVE — immediate 1930 lien advised' if is_golden else 'Standard'}. "
            f"Extracted {len(entities)} structured IoCs."
        ),
    }
