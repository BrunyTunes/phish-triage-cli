#!/usr/bin/env python3
"""
SOC Phishing Email & IOC Triage CLI
Parses raw .eml files to inspect authentication headers (SPF/DKIM/DMARC),
detect From/Reply-To/Return-Path spoofing, hash attachments, and extract defanged IOCs.
"""

import argparse
import email
from email import policy
from email.utils import parseaddr
import hashlib
import json
import re
import sys
from pathlib import Path
from urllib.parse import urlparse


URL_REGEX = re.compile(r'https?://[^\s<>"\'\)]+', re.IGNORECASE)
IPV4_REGEX = re.compile(r'\b(?:\d{1,3}\.){3}\d{1,3}\b')


def defang_url(url: str) -> str:
    return url.replace("http://", "hxxp://").replace("https://", "hxxps://").replace(".", "[.]")


def defang_ip(ip: str) -> str:
    return ip.replace(".", "[.]")


def is_private_ip(ip: str) -> bool:
    octets = ip.split(".")
    if len(octets) != 4 or not all(o.isdigit() and 0 <= int(o) <= 255 for o in octets):
        return True
    first, second = int(octets[0]), int(octets[1])
    return (
        first == 10
        or first == 127
        or (first == 172 and 16 <= second <= 31)
        or (first == 192 and second == 168)
    )


def parse_auth_results(auth_header: str) -> dict:
    results = {"spf": "not found", "dkim": "not found", "dmarc": "not found"}
    if not auth_header:
        return results
    lower = auth_header.lower()
    for proto in results:
        match = re.search(rf"{proto}=(pass|fail|softfail|neutral|none|temperror|permerror)", lower)
        if match:
            results[proto] = match.group(1).upper()
    return results


def analyze_eml(file_path: Path) -> dict:
    raw_bytes = file_path.read_bytes()
    msg = email.message_from_bytes(raw_bytes, policy=policy.default)

    from_display, from_addr = parseaddr(msg.get("From", ""))
    reply_display, reply_addr = parseaddr(msg.get("Reply-To", ""))
    _, return_path = parseaddr(msg.get("Return-Path", ""))

    from_domain = from_addr.split("@")[-1].lower() if "@" in from_addr else ""
    reply_domain = reply_addr.split("@")[-1].lower() if "@" in reply_addr else ""
    return_domain = return_path.split("@")[-1].lower() if "@" in return_path else ""

    spoofing_flags = []
    if reply_domain and from_domain and reply_domain != from_domain:
        spoofing_flags.append(f"Reply-To domain mismatch ({from_domain} != {reply_domain})")
    if return_domain and from_domain and return_domain != from_domain:
        spoofing_flags.append(f"Return-Path domain mismatch ({from_domain} != {return_domain})")

    auth_summary = parse_auth_results(msg.get("Authentication-Results", ""))
    for proto, status in auth_summary.items():
        if status in {"FAIL", "SOFTFAIL"}:
            spoofing_flags.append(f"{proto.upper()} check returned {status}")

    received_headers = msg.get_all("Received", [])
    relay_ips = []
    for header in received_headers:
        for ip in IPV4_REGEX.findall(header):
            if not is_private_ip(ip) and ip not in relay_ips:
                relay_ips.append(ip)

    body_chunks = []
    attachments = []

    for part in msg.walk():
        content_disposition = str(part.get("Content-Disposition", ""))
        filename = part.get_filename()
        if filename or "attachment" in content_disposition.lower():
            payload = part.get_payload(decode=True) or b""
            attachments.append({
                "filename": filename or "unnamed_attachment",
                "content_type": part.get_content_type(),
                "size_bytes": len(payload),
                "sha256": hashlib.sha256(payload).hexdigest(),
            })
        elif part.get_content_type() in {"text/plain", "text/html"}:
            try:
                body_chunks.append(part.get_content())
            except Exception:
                payload = part.get_payload(decode=True) or b""
                body_chunks.append(payload.decode("utf-8", errors="replace"))

    full_body = "\n".join(body_chunks)
    raw_urls = sorted(set(URL_REGEX.findall(full_body)))
    domains = sorted({urlparse(u).netloc.lower() for u in raw_urls if urlparse(u).netloc})

    risk_score = len(spoofing_flags) * 25 + len(attachments) * 20 + (15 if raw_urls else 0)
    verdict = "HIGH RISK" if risk_score >= 50 else "SUSPICIOUS" if risk_score >= 25 else "LOW RISK"

    return {
        "file": file_path.name,
        "verdict": verdict,
        "risk_score": min(risk_score, 100),
        "headers": {
            "subject": msg.get("Subject", "(No Subject)"),
            "date": msg.get("Date", "(No Date)"),
            "from": f"{from_display} <{from_addr}>".strip(),
            "to": msg.get("To", ""),
            "reply_to": reply_addr or "None",
            "return_path": return_path or "None",
            "authentication": auth_summary,
        },
        "anomalies": spoofing_flags,
        "iocs": {
            "external_relay_ips": [defang_ip(ip) for ip in relay_ips],
            "defanged_urls": [defang_url(u) for u in raw_urls],
            "domains": [defang_ip(d) for d in domains],
            "attachments": attachments,
        },
    }


def print_report(report: dict) -> None:
    print("=" * 64)
    print(f"SOC PHISHING TRIAGE REPORT | {report['file']}")
    print(f"VERDICT: {report['verdict']} (Risk Score: {report['risk_score']}/100)")
    print("=" * 64)
    h = report["headers"]
    print(f"Subject     : {h['subject']}")
    print(f"Date        : {h['date']}")
    print(f"From        : {h['from']}")
    print(f"To          : {h['to']}")
    print(f"Reply-To    : {h['reply_to']}")
    print(f"Return-Path : {h['return_path']}")
    auth = h["authentication"]
    print(f"Auth Checks : SPF={auth['spf']} | DKIM={auth['dkim']} | DMARC={auth['dmarc']}")

    print("\n[!] Header & Spoofing Anomalies:")
    if report["anomalies"]:
        for flag in report["anomalies"]:
            print(f"  - {flag}")
    else:
        print("  - None detected")

    iocs = report["iocs"]
    print("\n[+] Extracted Network IOCs (Defanged):")
    print(f"  - Relay IPs : {', '.join(iocs['external_relay_ips']) or 'None'}")
    print(f"  - Domains   : {', '.join(iocs['domains']) or 'None'}")
    if iocs["defanged_urls"]:
        for url in iocs["defanged_urls"]:
            print(f"  - URL       : {url}")
    else:
        print("  - URLs      : None")

    print("\n[+] Attachments & File Hashes:")
    if iocs["attachments"]:
        for att in iocs["attachments"]:
            print(f"  - {att['filename']} ({att['content_type']}, {att['size_bytes']} bytes)")
            print(f"    SHA-256: {att['sha256']}")
    else:
        print("  - None")
    print("=" * 64)


def main():
    parser = argparse.ArgumentParser(description="Triage a raw .eml phishing email and extract defanged IOCs.")
    parser.add_argument("eml_file", type=Path, help="Path to the .eml file to analyze")
    parser.add_argument("--json", action="store_true", help="Output structured JSON for SIEM/SOAR ingestion")
    args = parser.parse_args()

    if not args.eml_file.is_file():
        print(f"Error: File not found -> {args.eml_file}", file=sys.stderr)
        sys.exit(1)

    report = analyze_eml(args.eml_file)
    if args.json:
        print(json.dumps(report, indent=2))
    else:
        print_report(report)


if __name__ == "__main__":
    main()
