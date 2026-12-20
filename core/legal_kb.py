"""Indian Cybercrime Legal Knowledge Base (BNS 2023, BNSS 2023, BSA 2023, IT Act 2000).

Maps detected crime categories to applicable statutory provisions and procedural
notice templates tailored for Tamil Nadu Police Cyber Crime Wing investigations.
"""

from __future__ import annotations

LEGAL_MATRIX: dict[str, list[dict[str, str]]] = {
    "UPI / Investment Fraud": [
        {
            "statute": "BNS 2023",
            "section": "Section 318(4)",
            "title": "Cheating and dishonestly inducing delivery of property",
            "relevance": "Applies to deceptive task/investment schemes inducing UPI or IMPS transfers.",
        },
        {
            "statute": "BNS 2023",
            "section": "Section 319(2)",
            "title": "Cheating by personation",
            "relevance": "Fake trading apps, cloned Telegram groups, or fabricated advisor identities.",
        },
        {
            "statute": "IT Act 2000",
            "section": "Section 66D",
            "title": "Cheating by personation using computer resource",
            "relevance": "Core cyber fraud section for online impersonation over UPI/messaging apps.",
        },
        {
            "statute": "BNSS 2023",
            "section": "Section 94 & Section 106",
            "title": "Summons for production of records & power to freeze tainted property",
            "relevance": "Enables immediate bank/NPCI/VASP KYC disclosure and debit-freeze of mule accounts.",
        },
        {
            "statute": "BSA 2023",
            "section": "Section 63",
            "title": "Admissibility of electronic records",
            "relevance": "Mandatory certificate with SHA-256 hash value for screenshots, CDRs, and bank logs.",
        },
    ],
    "Phishing / APK Malware": [
        {
            "statute": "IT Act 2000",
            "section": "Section 66C",
            "title": "Identity theft",
            "relevance": "Stealing banking credentials, OTPs, or digital identities via fake portals/APKs.",
        },
        {
            "statute": "IT Act 2000",
            "section": "Section 66D",
            "title": "Cheating by personation using computer resource",
            "relevance": "Impersonating TNEB, SBI, HDFC, or government portals via spoofed domains/SMS.",
        },
        {
            "statute": "IT Act 2000",
            "section": "Section 43(c) r/w 66",
            "title": "Introduction of computer contaminant / malware",
            "relevance": "Applies to malicious .apk distribution used to intercept SMS/OTPs.",
        },
        {
            "statute": "BNS 2023",
            "section": "Section 318(4)",
            "title": "Cheating and dishonestly inducing delivery of property",
            "relevance": "Unauthorized financial depletion following credential compromise.",
        },
        {
            "statute": "BSA 2023",
            "section": "Section 63",
            "title": "Admissibility of electronic records",
            "relevance": "Hash-seals raw email headers (.eml), phishing URL captures, and APK binary hashes.",
        },
    ],
    "Digital Arrest / Impersonation": [
        {
            "statute": "BNS 2023",
            "section": "Section 204",
            "title": "Personating a public servant",
            "relevance": "Scammers posing as Police, CBI, ED, Customs, or TRAI officers on video calls.",
        },
        {
            "statute": "BNS 2023",
            "section": "Section 308(2)",
            "title": "Extortion",
            "relevance": "Inducing panic/coercion to transfer funds under fabricated arrest threats.",
        },
        {
            "statute": "BNS 2023",
            "section": "Section 319(2)",
            "title": "Cheating by personation",
            "relevance": "Deceptive impersonation of law enforcement personnel.",
        },
        {
            "statute": "IT Act 2000",
            "section": "Section 66D",
            "title": "Cheating by personation using computer resource",
            "relevance": "Video/VoIP call spoofing and forged digital warrants.",
        },
        {
            "statute": "BNSS 2023",
            "section": "Section 94 & Section 106",
            "title": "Production of telecom/banking logs & freezing crime proceeds",
            "relevance": "Requisition VoIP/IPDR/CDR logs and place urgent lien on multi-hop mule accounts.",
        },
        {
            "statute": "BSA 2023",
            "section": "Section 63",
            "title": "Admissibility of electronic records",
            "relevance": "Certifies call recordings, forged warrant PDFs, and bank UTR logs.",
        },
    ],
    "Job / Task Scam": [
        {
            "statute": "BNS 2023",
            "section": "Section 318(4)",
            "title": "Cheating and dishonestly inducing delivery of property",
            "relevance": "Prepaid task deposits, hotel review scams, and fake commission unlocking.",
        },
        {
            "statute": "IT Act 2000",
            "section": "Section 66D",
            "title": "Cheating by personation using computer resource",
            "relevance": "Impersonating HR recruiters or reputable brands via WhatsApp/Telegram.",
        },
        {
            "statute": "BNSS 2023",
            "section": "Section 94",
            "title": "Summons to produce document or electronic communication",
            "relevance": "Obtain Telegram/WhatsApp subscriber records, KYC, and UPI trail.",
        },
        {
            "statute": "BSA 2023",
            "section": "Section 63",
            "title": "Admissibility of electronic records",
            "relevance": "Preserves chat exports, payment receipts, and task portal screenshots.",
        },
    ],
    "SIM Swap / Account Takeover": [
        {
            "statute": "IT Act 2000",
            "section": "Section 66C",
            "title": "Identity theft",
            "relevance": "Fraudulent use of victim's SIM/OTP/Aadhaar credentials to take over accounts.",
        },
        {
            "statute": "IT Act 2000",
            "section": "Section 66",
            "title": "Computer related offences",
            "relevance": "Unauthorized access and modification of banking/email account settings.",
        },
        {
            "statute": "BNS 2023",
            "section": "Section 318(4) & 336",
            "title": "Cheating & Forgery (fake KYC documents for duplicate SIM)",
            "relevance": "Covers forged ID submission to telecom outlets during unauthorized SIM reissue.",
        },
        {
            "statute": "BNSS 2023",
            "section": "Section 94",
            "title": "Requisition of TSP eKYC, CAF & IMEI logs",
            "relevance": "Mandates telecom provider to furnish duplicate SIM issuance audit trail.",
        },
    ],
}

DEFAULT_SECTIONS = [
    {
        "statute": "BNS 2023",
        "section": "Section 318(4)",
        "title": "Cheating and dishonestly inducing delivery of property",
        "relevance": "General cyber-enabled financial or property fraud.",
    },
    {
        "statute": "IT Act 2000",
        "section": "Section 66D",
        "title": "Cheating by personation using computer resource",
        "relevance": "Applicable when digital communication networks are used for deception.",
    },
    {
        "statute": "BNSS 2023",
        "section": "Section 94",
        "title": "Notice for production of digital/financial records",
        "relevance": "Requests ISP, TSP, Bank, or Intermediary data disclosure.",
    },
    {
        "statute": "BSA 2023",
        "section": "Section 63",
        "title": "Admissibility of electronic records",
        "relevance": "Mandatory cryptographic hash certificate for court admissibility.",
    },
]


def get_legal_sections(crime_type: str) -> list[dict[str, str]]:
    return LEGAL_MATRIX.get(crime_type, DEFAULT_SECTIONS)
