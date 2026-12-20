"""Deterministic digital forensics utilities for KAVALAN-AI.

Provides:
- SHA-256 chain-of-custody hashing (Section 63, BSA 2023 readiness)
- Phishing URL heuristic risk analyzer (typosquatting, suspicious TLDs, entropy)
- Email header spoofing analyzer (SPF / DKIM / DMARC / Reply-To / Received hops)
"""

from __future__ import annotations

import hashlib
import math
import re
from collections import Counter
from typing import Any
from urllib.parse import urlparse

SUSPICIOUS_TLDS = {
    ".xyz", ".top", ".buzz", ".click", ".link", ".rest", ".tk", ".ml", ".ga", ".cf",
    ".shop", ".icu", ".vip", ".online", ".site", ".live", ".support", ".help",
}

TARGETED_BRANDS = {
    "sbi": ["sbi", "yono", "onlinesbi"],
    "hdfc": ["hdfc", "hdfcbank"],
    "icici": ["icici", "imobile"],
    "axis": ["axis", "axisbank"],
    "tneb": ["tneb", "tangedco", "ebill"],
    "npci": ["npci", "bhim", "upi"],
    "police": ["tnpolice", "cybercrime", "cbi", "ncrp", "rbi", "trai"],
    "kyc": ["kyc", "pan", "aadhaar", "aadhar", "epfo"],
}

PHISHING_KEYWORDS = [
    "kyc", "verify", "update", "suspended", "blocked", "refund", "reward",
    "ebill", "electricity", "apk", "login", "secure", "alert", "urgent",
    "cashback", "bonus", "task", "invest", "double", "claim", "freeze",
]

OFFICIAL_DOMAINS = {
    "onlinesbi.sbi", "sbi.co.in", "hdfcbank.com", "icicibank.com", "axisbank.com",
    "tangedco.gov.in", "tnebnet.org", "npci.org.in", "cybercrime.gov.in",
    "eservices.tnpolice.gov.in", "rbi.org.in", "uidai.gov.in",
}


def sha256_text(content: str) -> str:
    return hashlib.sha256(content.encode("utf-8")).hexdigest()


def shannon_entropy(text: str) -> float:
    if not text:
        return 0.0
    counts = Counter(text)
    length = len(text)
    return round(-sum((c / length) * math.log2(c / length) for c in counts.values()), 2)


def analyze_url(raw_url: str) -> dict[str, Any]:
    url = raw_url.strip()
    if not re.match(r"^https?://", url, re.IGNORECASE):
        url = "http://" + url
    parsed = urlparse(url)
    host = (parsed.hostname or "").lower()
    path = (parsed.path or "").lower()
    scheme = parsed.scheme.lower()

    signals: list[str] = []
    score = 10

    if host in OFFICIAL_DOMAINS or any(host.endswith("." + d) for d in OFFICIAL_DOMAINS):
        return {
            "url": raw_url,
            "host": host,
            "risk_score": 5,
            "verdict": "BENIGN_OFFICIAL",
            "signals": ["Matches known official Indian government / banking domain allowlist."],
            "entropy": shannon_entropy(host),
        }

    if scheme == "http":
        score += 18
        signals.append("Uses unencrypted HTTP instead of HTTPS.")

    if re.fullmatch(r"\d{1,3}(?:\.\d{1,3}){3}", host):
        score += 35
        signals.append("Raw IP address used as hostname (common in ephemeral C2 / APK drops).")

    matched_tld = next((tld for tld in SUSPICIOUS_TLDS if host.endswith(tld)), None)
    if matched_tld:
        score += 24
        signals.append(f"High-abuse TLD detected ({matched_tld}).")

    hyphen_count = host.count("-")
    if hyphen_count >= 2:
        score += 15
        signals.append(f"Multiple hyphens in hostname ({hyphen_count}) — typical lure pattern.")

    matched_brands = []
    for brand, tokens in TARGETED_BRANDS.items():
        if any(tok in host for tok in tokens):
            matched_brands.append(brand.upper())
    if matched_brands:
        score += 28
        signals.append(f"Brand / agency impersonation keywords in domain: {', '.join(matched_brands)}.")

    kw_hits = [kw for kw in PHISHING_KEYWORDS if kw in (host + path)]
    if kw_hits:
        score += min(20, len(kw_hits) * 6)
        signals.append(f"Urgency / lure keywords: {', '.join(kw_hits[:5])}.")

    if path.endswith(".apk"):
        score += 35
        signals.append("Direct Android APK download link (high malware / SMS-stealer risk).")

    entropy = shannon_entropy(host)
    if entropy > 3.8:
        score += 10
        signals.append(f"Elevated hostname entropy ({entropy}) suggests algorithmically generated domain.")

    score = min(99, score)
    verdict = "CRITICAL_PHISHING" if score >= 75 else ("SUSPICIOUS" if score >= 45 else "LOW_RISK")
    return {
        "url": raw_url,
        "host": host,
        "scheme": scheme,
        "risk_score": score,
        "verdict": verdict,
        "entropy": entropy,
        "signals": signals or ["No major lexical anomalies detected."],
    }


def analyze_email_headers(headers_raw: str) -> dict[str, Any]:
    if not (headers_raw or "").strip():
        return {"present": False, "spoofing_risk": 0, "verdict": "NOT_PROVIDED", "signals": []}

    text = headers_raw.strip()
    lower = text.lower()

    def _header(name: str) -> str:
        m = re.search(rf"^{name}:\s*(.+)$", text, re.IGNORECASE | re.MULTILINE)
        return m.group(1).strip() if m else ""

    from_hdr = _header("From")
    reply_to = _header("Reply-To")
    return_path = _header("Return-Path")
    auth_results = _header("Authentication-Results")
    subject = _header("Subject")
    x_orig_ip = _header("X-Originating-IP")

    ips = sorted(set(re.findall(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", text)))
    spf = "fail" if "spf=fail" in lower or "spf=softfail" in lower else ("pass" if "spf=pass" in lower else "missing")
    dkim = "fail" if "dkim=fail" in lower else ("pass" if "dkim=pass" in lower else "missing")
    dmarc = "fail" if "dmarc=fail" in lower else ("pass" if "dmarc=pass" in lower else "missing")

    def _extract_domain(val: str) -> str:
        m = re.search(r"@([a-zA-Z0-9.-]+\.[a-zA-Z]{2,})", val)
        return m.group(1).lower() if m else ""

    from_dom = _extract_domain(from_hdr)
    reply_dom = _extract_domain(reply_to)
    ret_dom = _extract_domain(return_path)

    signals: list[str] = []
    score = 0
    if spf in ("fail", "missing"):
        score += 28 if spf == "fail" else 12
        signals.append(f"SPF authentication: {spf.upper()}.")
    if dkim in ("fail", "missing"):
        score += 22 if dkim == "fail" else 10
        signals.append(f"DKIM signature: {dkim.upper()}.")
    if dmarc in ("fail", "missing"):
        score += 22 if dmarc == "fail" else 10
        signals.append(f"DMARC alignment: {dmarc.upper()}.")
    if from_dom and reply_dom and from_dom != reply_dom:
        score += 22
        signals.append(f"From/Reply-To domain mismatch ({from_dom} ≠ {reply_dom}) — phishing redirect.")
    if from_dom and ret_dom and from_dom != ret_dom:
        score += 18
        signals.append(f"From/Return-Path mismatch ({from_dom} ≠ {ret_dom}) — spoofed envelope sender.")
    if any(b in from_dom for b in ("tneb", "sbi", "hdfc", "icici", "police", "cbi")) and not from_dom.endswith(
        (".gov.in", ".co.in", ".sbi", "hdfcbank.com", "icicibank.com")
    ):
        score += 20
        signals.append(f"Display sender impersonates regulated entity using unofficial domain ({from_dom}).")

    score = min(99, score)
    verdict = "SPOOFED_MALICIOUS" if score >= 65 else ("SUSPICIOUS" if score >= 35 else "AUTHENTIC")
    return {
        "present": True,
        "from": from_hdr,
        "reply_to": reply_to,
        "return_path": return_path,
        "subject": subject,
        "originating_ips": ips,
        "x_originating_ip": x_orig_ip,
        "auth": {"spf": spf, "dkim": dkim, "dmarc": dmarc, "raw": auth_results},
        "spoofing_risk": score,
        "verdict": verdict,
        "signals": signals or ["Authentication checks passed with aligned sender domains."],
    }
