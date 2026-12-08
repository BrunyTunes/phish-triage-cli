# SOC Phishing Email & IOC Triage CLI (`phish-triage-cli`)

A zero-dependency Python command-line utility built to accelerate Tier 1 Security Operations Center (SOC) phishing investigations. It ingests raw `.eml` files, validates email authentication headers (`SPF`, `DKIM`, `DMARC`), flags sender spoofing anomalies, hashes attachments, and extracts defanged Indicators of Compromise (IOCs) for incident tickets or SIEM/SOAR ingestion.

---

## Key Capabilities

* **Header & Spoofing Detection:** Compares `From`, `Reply-To`, and `Return-Path` domains to catch lookalike or mismatched sender infrastructure, and parses `Authentication-Results` (`SPF`, `DKIM`, `DMARC`).
* **Automated IOC Extraction & Defanging:** Parses external relay IP addresses from `Received` headers alongside embedded body URLs and domains, automatically defanging them (`hxxps://`, `[.]`) to prevent accidental clicks during triage.
* **Attachment Hashing:** Identifies attached payloads (`Content-Disposition: attachment`) and calculates **SHA-256** cryptographic hashes without executing or opening the file.
* **Risk Scoring & SIEM/SOAR Output:** Assigns a weighted triage verdict (`LOW RISK`, `SUSPICIOUS`, `HIGH RISK`) and supports `--json` output for automated pipeline ingestion.

---

## Sample Triage Output

Running the tool against the included synthetic phishing sample (`samples/suspicious_invoice.eml`):

![SOC Phishing Triage CLI Output](triage-output.png)

---

## Repository Structure

```text
phish-triage-cli/
├── README.md
├── triage.py
├── triage-output.png
└── samples/
    └── suspicious_invoice.eml
```

---

## Usage

Requires **Python 3.8+** (uses only Python standard library modules: `email`, `re`, `hashlib`, `urllib.parse`, `argparse`, `json`).

### Standard Human-Readable Triage Report
```bash
python3 triage.py samples/suspicious_invoice.eml
```

### Structured JSON Output (for SIEM / SOAR Pipelines)
```bash
python3 triage.py samples/suspicious_invoice.eml --json
```

---

## MITRE ATT&CK Mapping

* **`T1566.001`** — Phishing: Spearphishing Attachment (`Invoice_88412.pdf.exe` double-extension executable lure)
* **`T1566.002`** — Phishing: Spearphishing Link (Credential harvesting portal URL embedded in email body)
* **`T1036.005`** — Masquerading: Match Legitimate Name or Location (`From` display name and domain spoofing)
