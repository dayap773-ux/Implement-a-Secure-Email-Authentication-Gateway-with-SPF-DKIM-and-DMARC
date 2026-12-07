#!/usr/bin/env python3
"""Inspect Authentication-Results and Received-SPF fields in an email header.

This tool reports claims made by the receiving mail system. It does not
cryptographically validate DKIM or perform live SPF/DMARC DNS evaluation.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from email import policy
from email.parser import BytesParser
from pathlib import Path
from typing import Any


METHOD_RE = re.compile(r"(?:^|;\s*)(spf|dkim|dmarc)\s*=\s*([a-z0-9_-]+)", re.I)
PROPERTY_RE = re.compile(
    r"(?:^|\s)([a-z][a-z0-9_-]*(?:\.[a-z][a-z0-9_-]*)*)\s*=\s*(?:\"([^\"]*)\"|([^;\s]+))",
    re.I,
)


def _properties(clause: str) -> dict[str, str]:
    return {m.group(1).lower(): (m.group(2) or m.group(3) or "") for m in PROPERTY_RE.finditer(clause)}


def parse_authentication_results(value: str) -> dict[str, Any]:
    """Parse a single Authentication-Results field conservatively."""
    pieces = value.split(";")
    authserv_id = pieces[0].strip() if pieces else ""
    results: list[dict[str, Any]] = []
    for piece in pieces[1:]:
        match = METHOD_RE.search("; " + piece.strip())
        if not match:
            continue
        method, result = match.group(1).lower(), match.group(2).lower()
        results.append({"method": method, "result": result, "properties": _properties(piece)})
    return {"authserv_id": authserv_id, "results": results}


def analyze(raw_headers: bytes) -> dict[str, Any]:
    message = BytesParser(policy=policy.default).parsebytes(raw_headers, headersonly=True)
    auth_fields = message.get_all("Authentication-Results", [])
    parsed = [parse_authentication_results(str(field)) for field in auth_fields]
    received_spf = [str(value) for value in message.get_all("Received-SPF", [])]
    from_values = [str(value) for value in message.get_all("From", [])]

    methods: dict[str, list[dict[str, Any]]] = {name: [] for name in ("spf", "dkim", "dmarc")}
    for field in parsed:
        for result in field["results"]:
            methods[result["method"]].append({**result, "authserv_id": field["authserv_id"]})

    dmarc_pass = any(item["result"] == "pass" for item in methods["dmarc"])
    return {
        "from": from_values,
        "authentication_results": parsed,
        "received_spf": received_spf,
        "summary": {
            name: [item["result"] for item in values] or ["not reported"]
            for name, values in methods.items()
        },
        "dmarc_pass_reported": dmarc_pass,
        "interpretation": (
            "A trusted receiver reported DMARC pass. Confirm the Authentication-Results field "
            "was added by that receiver and inspect aligned SPF/DKIM identifiers."
            if dmarc_pass
            else "No DMARC pass was reported in the supplied headers. This is not a live DNS or "
            "cryptographic verification; inspect trusted receiver results and alignment."
        ),
        "limitations": [
            "Header authentication results are claims and can be forged outside a trusted mail path.",
            "This utility does not evaluate SPF DNS policy or validate DKIM signatures against the message body.",
            "DMARC passes when at least one passing SPF or DKIM identity aligns with the visible From domain.",
        ],
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Summarize SPF, DKIM, and DMARC results in raw email headers.")
    parser.add_argument("header_file", nargs="?", help="file containing raw headers (defaults to stdin)")
    parser.add_argument("--json", action="store_true", help="emit machine-readable JSON")
    args = parser.parse_args()
    try:
        raw = Path(args.header_file).read_bytes() if args.header_file else sys.stdin.buffer.read()
        report = analyze(raw)
    except OSError as exc:
        parser.error(str(exc))
    if args.json:
        print(json.dumps(report, indent=2))
    else:
        print("Email authentication summary")
        print("From:", ", ".join(report["from"]) or "not found")
        for name, values in report["summary"].items():
            print(f"{name.upper()}: {', '.join(values)}")
        print("DMARC:", "pass reported" if report["dmarc_pass_reported"] else "no pass reported")
        print("\n" + report["interpretation"])
        for field in report["authentication_results"]:
            print(f"\nAuthentication-Results from {field['authserv_id'] or '(unspecified server)'}:")
            for result in field["results"]:
                props = ", ".join(f"{k}={v}" for k, v in result["properties"].items())
                print(f"  {result['method']}={result['result']}" + (f" ({props})" if props else ""))
        if report["received_spf"]:
            print("\nReceived-SPF:")
            for value in report["received_spf"]:
                print("  " + value)
        print("\nCaution: trust only results inserted by your receiving mail system.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
