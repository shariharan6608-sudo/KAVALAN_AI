"""Agent 3: Money Trail & Mule Graph Agent.

Traces multi-hop UPI / IMPS / RTGS / Crypto fund flows, detects layering,
smurfing (rapid split transfers), and crypto P2P exits, and prioritizes mule
accounts for urgent Section 94 / 106 BNSS debit-freeze notices.
"""

from __future__ import annotations

from collections import Counter
from typing import Any


def run_money_trail(case_data: dict[str, Any], loss_amount: float) -> dict[str, Any]:
    txs = list(case_data.get("evidence_transactions") or [])
    if not txs and loss_amount > 0:
        # Synthesize a clearly labeled provisional hop placeholder if no bank CSV was attached
        return {
            "agent": "Money Trail Agent",
            "transactions": [],
            "max_hop": 0,
            "freeze_targets": [],
            "recoverable_inr": 0.0,
            "patterns_detected": ["AWAITING_BANK_UTR_LOG"],
            "confidence": 0.65,
            "thought": (
                f"Declared loss ₹{loss_amount:,.0f}, but no structured UTR/bank statement trail attached yet. "
                "Recommending immediate NPCI/Bank requisition under Section 94 BNSS to populate hop layers."
            ),
        }

    analyzed_txs: list[dict[str, Any]] = []
    receiver_counts = Counter(str(t.get("to_account", "")) for t in txs)
    patterns: list[str] = []
    freeze_targets: list[dict[str, Any]] = []
    total_l1 = 0.0
    max_hop = 0

    for t in txs:
        hop = int(t.get("hop_layer", 1))
        max_hop = max(max_hop, hop)
        amount = float(t.get("amount", 0))
        rail = str(t.get("rail", "UPI")).upper()
        to_acc = str(t.get("to_account", "")).strip()
        from_acc = str(t.get("from_account", "")).strip()
        bank_or_vasp = str(t.get("bank_or_vasp", "Unknown"))

        if hop == 1:
            total_l1 += amount

        risk_flag = "NORMAL"
        freeze = 0
        if "CRYPTO" in rail or "USDT" in rail or to_acc.startswith(("TRX-", "0x")):
            risk_flag = "CRYPTO_EXIT"
            freeze = 1
            if "CRYPTO_OFFRAMP_DETECTED" not in patterns:
                patterns.append("CRYPTO_OFFRAMP_DETECTED")
        elif hop >= 2 and amount >= 50000:
            risk_flag = "MULE_LAYERING"
            freeze = 1
            if "MULTI_HOP_LAYERING" not in patterns:
                patterns.append("MULTI_HOP_LAYERING")
        elif receiver_counts[to_acc] >= 2:
            risk_flag = "HUB_CONCENTRATION"
            freeze = 1
            if "SMURFING_OR_CONSOLIDATION" not in patterns:
                patterns.append("SMURFING_OR_CONSOLIDATION")
        elif hop == 1 and amount >= 25000:
            risk_flag = "PRIMARY_MULE"
            freeze = 1

        rec = {
            "tx_ref": str(t.get("tx_ref", "UTR-PENDING")),
            "hop_layer": hop,
            "from_account": from_acc,
            "to_account": to_acc,
            "amount": amount,
            "rail": rail,
            "bank_or_vasp": bank_or_vasp,
            "timestamp": str(t.get("timestamp", "")),
            "risk_flag": risk_flag,
            "freeze_recommended": freeze,
        }
        analyzed_txs.append(rec)
        if freeze:
            freeze_targets.append(
                {
                    "account": to_acc,
                    "bank_or_vasp": bank_or_vasp,
                    "hop_layer": hop,
                    "amount_inr": amount,
                    "reason": risk_flag,
                }
            )

    if max_hop >= 3 and "RAPID_3_HOP_LAUNDERING" not in patterns:
        patterns.append("RAPID_3_HOP_LAUNDERING")

    # Estimate realistically freezable exposure (prioritize Layer 1-2 bank rails)
    recoverable = sum(
        t["amount"] for t in analyzed_txs if t["freeze_recommended"] == 1 and t["risk_flag"] != "CRYPTO_EXIT"
    )
    if recoverable == 0:
        recoverable = sum(t["amount"] for t in analyzed_txs if t["freeze_recommended"] == 1)

    thought = (
        f"Traced {len(analyzed_txs)} transaction(s) across {max_hop} hop layer(s). "
        f"Patterns: {', '.join(patterns) or 'Direct transfer'}. "
        f"Flagged {len(freeze_targets)} high-priority account(s)/wallet(s) for urgent freeze "
        f"(traceable INR exposure: ₹{recoverable:,.0f})."
    )

    return {
        "agent": "Money Trail Agent",
        "transactions": analyzed_txs,
        "max_hop": max_hop,
        "freeze_targets": freeze_targets,
        "recoverable_inr": round(recoverable, 2),
        "layer1_total_inr": round(total_l1, 2),
        "patterns_detected": patterns or ["DIRECT_TRANSFER"],
        "confidence": 0.93,
        "thought": thought,
    }
