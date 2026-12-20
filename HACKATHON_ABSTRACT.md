# KAVALAN-AI: Autonomous Multi-Agent Cybercrime Investigation & Evidence Intelligence Platform

**Event:** TN Police Hackathon 2026 — Hosted by Cyber Crime Wing, Tamil Nadu Police  
**Track:** 1. Agentic AI for Cybercrime Investigation  
**Abstract Submission Deadline:** 27th December 2026  

---

## 1. Problem Statement
Investigating officers in cybercrime police stations face an exponential surge in financial fraud, Telegram/UPI investment scams, "Digital Arrest" impersonation, and TNEB/bank KYC phishing attacks. During the critical **Golden Hour** (first 1–2 hours after fraud), investigators must manually:
- Read unstructured complaints in **English, Tamil, and Tanglish**
- Extract scattered Indicators of Compromise (**UPI IDs, bank accounts, IFSCs, UTRs, phone numbers, URLs, IPs, crypto wallets**)
- Check whether the same mule accounts or phishing servers appear across **multiple districts**
- Trace multi-hop fund flows (UPI → IMPS → Crypto P2P exit)
- Analyze spoofed email headers and phishing links
- Map offenses to updated laws (**BNS 2023, BNSS 2023, BSA 2023, IT Act 2000**)
- Draft urgent **Section 94/106 BNSS** freeze notices and **Section 63 BSA** electronic evidence certificates

This manual triage delays account freezes and hides organized cross-district syndicates operating behind shared mule hubs.

## 2. Proposed Solution — KAVALAN-AI
**KAVALAN-AI** is a **Human-in-the-Loop (HITL) Multi-Agent Cybercrime Investigation Platform** orchestrated by a Supervisor Agent that coordinates **6 specialized autonomous AI agents** with full reasoning transparency and cryptographic chain-of-custody:

1. **Intake & Triage Agent (Multilingual):** Parses English, Tamil, and Tanglish complaints; classifies modus operandi; computes **Golden Hour** urgency & priority score; extracts structured IoCs.
2. **OSINT & Entity Correlation Agent:** Cross-queries Threat Intelligence / NCRP-style mule registries and **all historical cases** to automatically expose hidden cross-district syndicate clusters.
3. **Money Trail & Mule Graph Agent:** Traces multi-hop UPI/IMPS/RTGS/Crypto P2P flows, detects layering/consolidation/off-ramps, and prioritizes accounts for urgent debit freeze.
4. **Digital Forensics & Artifact Agent:** Evaluates phishing URLs (typosquatting, high-abuse TLDs, brand impersonation, entropy, APK drops) and SMTP headers (SPF/DKIM/DMARC, Reply-To mismatch), sealing every artifact with **SHA-256 hashes** for **Section 63 BSA 2023** readiness.
5. **Legal & Statutory Mapping Agent:** Automatically maps detected offenses and syndicate indicators to **BNS 2023 (e.g., Sec 318(4), 319(2), 204, 308(2), 111)**, **IT Act 2000 (Sec 66C, 66D)**, **BNSS 2023 (Sec 94, 106)**, and **BSA 2023 (Sec 63)**.
6. **Report & Notice Drafting Agent:** Generates court-ready drafts — **Section 94/106 BNSS Bank/NPCI Freeze Notice**, **Telecom/ISP CDR/IPDR Requisition**, and **Section 63 BSA Certificate** — strictly gated behind **Investigating Officer HITL Approval**.

## 3. Key Innovations & Differentiation
- **Explainable Multi-Agent Execution:** Live Server-Sent Events (SSE) stream each agent's thought process, tool call, confidence score, and execution time.
- **Cross-District Syndicate Graph:** Interactive force-directed entity graph visually links seemingly isolated complaints across Chennai, Coimbatore, Madurai, Trichy, and Salem.
- **Tamper-Evident Audit Chain:** Every AI step and officer approval is stored in a **SHA-256 hash-chained SQLite audit ledger** with real-time integrity verification.
- **Zero-Data-Leakage Offline Mode + Hybrid LLM:** Works **100% locally with zero external API keys** (so sensitive police complaints never leave premises), while optionally supporting live Gemini API reasoning when approved.
- **India's 2023 Criminal Law Ready:** Built natively for **BNS, BNSS, and BSA 2023** rather than outdated IPC/CrPC/65B references.

## 4. Technical Architecture
- **Backend:** Python 3 modular multi-agent orchestrator, REST + SSE streaming server, SQLite WAL persistence, SHA-256 hash-chain audit engine, deterministic forensics analyzers, optional Gemini REST adapter.
- **Frontend:** Responsive Cyber Command Center SPA featuring live SSE pipeline visualizer, multi-hop money trail lanes, interactive HTML5 Canvas force-directed syndicate graph, HITL approval & printable PDF notice viewer, and grounded Investigator Copilot.

## 5. Expected Impact
- **Triage & Notice Drafting Time:** Reduced from ~2–3 hours per complaint to **< 10 seconds** for draft readiness (subject to officer sign-off).
- **Golden Hour Recovery Rate:** Immediate prioritization of Layer 1/2 bank/UPI freeze targets before funds exit to crypto P2P desks.
- **Syndicate Disruption:** Automatic discovery of shared mule UPI handles, phone handlers, and phishing kit IPs across Tamil Nadu districts.
- **Court Admissibility:** Built-in SHA-256 artifact sealing and Section 63 BSA certificate drafting improve evidentiary robustness.

## 6. Ethics, Privacy & Governance
- **Human-in-the-Loop Enforcement:** No external freeze notice or legal certificate is dispatched without sworn officer verification, identity logging, and approval.
- **Synthetic Data Safeguard:** Prototype uses 100% fictional accounts, RFC-5737 test IP ranges, and anonymized complainant aliases.
