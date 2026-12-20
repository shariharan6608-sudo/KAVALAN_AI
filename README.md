# KAVALAN-AI — Agentic AI for Cybercrime Investigation

> **TN Police Hackathon 2026 (Cyber Crime Wing)** — Track 1 Prototype  
> An autonomous, **Human-in-the-Loop (HITL) multi-agent cybercrime investigation platform** built for rapid Golden Hour triage, cross-district syndicate correlation, multi-hop money-trail tracing, digital forensics sealing, and automated BNS/BNSS/BSA 2023 notice drafting.

## Architecture

```mermaid
flowchart LR
    U["Complaint Intake\n(EN / தமிழ் / Tanglish)"] --> S["Supervisor Orchestrator\n(Live SSE Streaming)"]
    S --> A1["1. Intake & Triage Agent\n(Crime Type, Golden Hour, IoCs)"]
    A1 --> A2["2. OSINT & Correlation Agent\n(Threat Intel + Cross-Case Graph)"]
    A2 --> A3["3. Money Trail Agent\n(Multi-Hop UPI/IMPS/Crypto)"]
    A3 --> A4["4. Digital Forensics Agent\n(URL/SMTP + SHA-256 Seal)"]
    A4 --> A5["5. Legal Mapping Agent\n(BNS / IT Act / BNSS / BSA)"]
    A5 --> A6["6. Report & Notice Agent\n(Sec 94 BNSS + Sec 63 BSA)"]
    A6 --> H["HITL Officer Approval\n(Sign / Approve / Reject)"]
    H --> DB[("SQLite + Hash-Chained\nAudit Ledger")]
```

## Quick Start (Zero Dependencies, Zero API Keys Required)

```bash
python app.py
```

Open your browser at **http://localhost:8000**

*(Optional: To augment the AI Copilot with live Gemini inference, set `GEMINI_API_KEY` in your environment before running `python app.py`.)*

## Key Features Included
- **Command Center Dashboard:** KPI metrics, Golden Hour alerts, district/category charts, syndicate hub warnings, and priority case queue.
- **Multilingual Case Intake:** Parses **English, Tamil script, and Tanglish** complaints with 3 one-click demo scenarios.
- **Live Multi-Agent Investigation Studio:** Real-time **Server-Sent Events (SSE)** stream showing all 6 agents executing with thoughts, tool calls, confidence scores, and durations.
- **Multi-Hop Money Trail Visualizer:** Groups transactions by hop layer (`L1 → L2 → L3 Crypto Exit`) and flags urgent debit-freeze targets.
- **Interactive Syndicate Graph:** Force-directed HTML5 Canvas graph linking cases and shared mule IoCs across Chennai, Coimbatore, Madurai, Trichy, and Salem.
- **Forensics Lab & BSA Sec 63 Vault:** Live URL phishing heuristic scanner, SMTP SPF/DKIM/DMARC spoofing analyzer, and SHA-256 evidence digests.
- **HITL Officer Approvals & Printable Notices:** Approve/reject drafts for **Section 94/106 BNSS** Bank/Telecom notices and **Section 63 BSA** certificates with print/PDF support.
- **Tamper-Evident Audit Ledger:** Every AI action and officer approval is SHA-256 hash-chained and verified in real time.
- **KAVALAN Investigator Copilot:** Slide-out assistant grounded in your live SQLite case database.

## 5 Pre-Seeded Synthetic Tamil Nadu Cases
1. `TNCCW-2026-0101` — **Chennai:** Golden Hour Telegram VIP Stock Investment Scam (₹4.85L, 3-hop UPI → Crypto P2P)
2. `TNCCW-2026-0102` — **Coimbatore:** TNEB Electricity Bill Phishing & APK Drop (₹1.62L, spoofed SMTP headers)
3. `TNCCW-2026-0103` — **Madurai:** Digital Arrest Fake CBI Video Call Extortion (₹12.40L, linked syndicate hub)
4. `TNCCW-2026-0104` — **Trichy:** Tanglish WhatsApp Hotel Review Task Scam (₹92K, multilingual triage demo)
5. `TNCCW-2026-0105` — **Salem:** SBI YONO KYC Phishing & Duplicate SIM Swap Alert (₹2.15L, shared phishing IP)

> **Privacy Notice:** All phone numbers (`+91-90000-00xxx`), IP addresses (RFC 5737 test ranges `198.51.100.x`, `203.0.113.x`), UPI IDs, and bank accounts are 100% synthetic placeholders.

## 2-Minute Hackathon Judge Demo Flow
1. Start on **Command Center** — point out the **Golden Hour** count, **Syndicate Hub Alerts**, and **Audit Chain: INTACT**.
2. Open **Syndicate Graph** — show the glowing red rings (`kavin.ent@okaxis`, `+91-90000-00109`, `198.51.100.42`) tying 5 district cases into 2 organized rings.
3. Go to **New Case Intake** → click **Tanglish Scam** → click **Launch 6-Agent Investigation** → watch all 6 agents stream live and auto-link to the existing Madurai/Chennai/Trichy syndicate!
4. Open **HITL Approvals** → inspect a **Section 94 BNSS** bank freeze notice → click **Approve & Sign** → click **View / Print**.
5. Open **Forensics & Audit** → run the URL/SMTP scanner and show the **cryptographically verified hash-chained audit ledger**.

## Project Structure
```
kavalan-ai/
├── app.py                   # Backend HTTP + REST + SSE server
├── HACKATHON_ABSTRACT.md    # Submission-ready abstract (Dec 27, 2026)
├── README.md                # Docs, architecture & demo flow
├── agents/                  # 6 autonomous agents + Supervisor Orchestrator
├── core/                    # SQLite DB, forensics, BNS/BNSS/BSA KB, optional LLM
├── data/                    # 5 synthetic TN cybercrime cases + Threat Intel DB
└── static/                  # Command Center SPA (HTML/CSS/JS)
```
