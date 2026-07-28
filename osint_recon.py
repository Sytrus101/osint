#!/usr/bin/env python3
"""
osint_recon.py — modular passive OSINT reconnaissance tool.

Collects publicly available information about a target domain or IP and
writes a structured JSON + Markdown report.

Modules:
  dns        Resolve A/AAAA/MX/NS/TXT/CNAME records
  crtsh      Enumerate subdomains from Certificate Transparency logs
  shodan     Host intelligence (InternetDB keyless, or full API with a key)
  harvester  Wrapper around theHarvester for emails/hosts
  whois      Registration data via the system whois client

Author: Sytrus101
License: MIT

SCOPE NOTE: every module here is passive — it queries third-party public
datasets rather than touching the target directly (theHarvester is the one
exception and can touch DNS). Only run this against domains you own or are
explicitly authorised to assess, and respect each API's terms of service.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import socket
import subprocess
import sys
import time
from dataclasses import dataclass, field, asdict
from datetime import datetime, timezone
from pathlib import Path

try:
    import requests
except ImportError:
    sys.exit("[!] Missing dependency: pip install requests")

try:
    import dns.resolver  # type: ignore
    HAVE_DNSPYTHON = True
except ImportError:
    HAVE_DNSPYTHON = False


USER_AGENT = "osint-recon/1.0 (educational OSINT tool)"
TIMEOUT = 15
DOMAIN_RE = re.compile(r"^(?!-)[A-Za-z0-9-]{1,63}(?<!-)(\.[A-Za-z0-9-]{1,63})+$")


# --------------------------------------------------------------------------- #
#  Output helpers
# --------------------------------------------------------------------------- #

class C:
    """ANSI colours. Disabled automatically when stdout is not a TTY."""
    ON = sys.stdout.isatty()
    RESET = "\033[0m" if ON else ""
    BOLD = "\033[1m" if ON else ""
    BLUE = "\033[94m" if ON else ""
    GREEN = "\033[92m" if ON else ""
    YELLOW = "\033[93m" if ON else ""
    RED = "\033[91m" if ON else ""
    GREY = "\033[90m" if ON else ""


def info(msg: str) -> None:
    print(f"{C.BLUE}[*]{C.RESET} {msg}")


def good(msg: str) -> None:
    print(f"{C.GREEN}[+]{C.RESET} {msg}")


def warn(msg: str) -> None:
    print(f"{C.YELLOW}[!]{C.RESET} {msg}")


def bad(msg: str) -> None:
    print(f"{C.RED}[-]{C.RESET} {msg}")


def banner(target: str) -> None:
    print(f"""{C.BOLD}{C.BLUE}
  ___  ____ ___ _   _ _____   ____
 / _ \\/ ___|_ _| \\ | |_   _| |  _ \\ ___  ___ ___  _ __
| | | \\___ \\| ||  \\| | | |   | |_) / _ \\/ __/ _ \\| '_ \\
| |_| |___) | || |\\  | | |   |  _ <  __/ (_| (_) | | | |
 \\___/|____/___|_| \\_| |_|   |_| \\_\\___|\\___\\___/|_| |_|
{C.RESET}{C.GREY}  passive reconnaissance · target: {target}{C.RESET}
""")


# --------------------------------------------------------------------------- #
#  Result container
# --------------------------------------------------------------------------- #

@dataclass
class Report:
    target: str
    target_type: str                      # "domain" or "ip"
    started_utc: str
    modules_run: list = field(default_factory=list)
    dns: dict = field(default_factory=dict)
    subdomains: list = field(default_factory=list)
    shodan: dict = field(default_factory=dict)
    harvester: dict = field(default_factory=dict)
    whois: str = ""
    errors: list = field(default_factory=list)


# --------------------------------------------------------------------------- #
#  Module 1 — DNS enumeration
# --------------------------------------------------------------------------- #

RECORD_TYPES = ["A", "AAAA", "MX", "NS", "TXT", "CNAME", "SOA"]


def dns_recon(domain: str, report: Report) -> None:
    """Resolve common record types. Uses dnspython if present, else `dig`."""
    info("DNS enumeration")
    results: dict[str, list[str]] = {}

    if HAVE_DNSPYTHON:
        resolver = dns.resolver.Resolver()
        resolver.timeout = 5
        resolver.lifetime = 8
        for rtype in RECORD_TYPES:
            try:
                answers = resolver.resolve(domain, rtype)
                results[rtype] = sorted({r.to_text() for r in answers})
            except dns.resolver.NoAnswer:
                continue
            except dns.resolver.NXDOMAIN:
                report.errors.append(f"dns: {domain} does not exist (NXDOMAIN)")
                bad(f"NXDOMAIN — {domain} is not registered / not resolvable")
                return
            except Exception as exc:                      # timeout, servfail, etc.
                report.errors.append(f"dns {rtype}: {exc.__class__.__name__}")
    elif shutil.which("dig"):
        warn("dnspython not installed — falling back to `dig`")
        for rtype in RECORD_TYPES:
            try:
                out = subprocess.run(
                    ["dig", "+short", domain, rtype],
                    capture_output=True, text=True, timeout=10,
                ).stdout.strip()
                if out:
                    results[rtype] = out.splitlines()
            except subprocess.TimeoutExpired:
                report.errors.append(f"dns {rtype}: dig timed out")
    else:
        report.errors.append("dns: neither dnspython nor dig available")
        bad("No DNS resolver available (pip install dnspython)")
        return

    report.dns = results
    for rtype, values in results.items():
        for value in values:
            good(f"{rtype:<6} {value}")
    if not results:
        warn("No DNS records returned")


# --------------------------------------------------------------------------- #
#  Module 2 — Certificate Transparency subdomain enumeration
# --------------------------------------------------------------------------- #

def crtsh_subdomains(domain: str, report: Report) -> None:
    """
    Pull subdomains out of Certificate Transparency logs via crt.sh.

    Every publicly trusted TLS certificate is logged to CT. Searching those
    logs reveals hostnames that never appear in DNS bruteforce wordlists —
    dev boxes, staging, VPN portals, internal-sounding names.
    """
    info("Certificate Transparency (crt.sh)")
    url = f"https://crt.sh/?q=%25.{domain}&output=json"
    try:
        resp = requests.get(url, headers={"User-Agent": USER_AGENT}, timeout=30)
        resp.raise_for_status()
        entries = resp.json()
    except ValueError:
        report.errors.append("crtsh: response was not valid JSON (site rate-limited?)")
        bad("crt.sh returned non-JSON — try again in a minute")
        return
    except requests.RequestException as exc:
        report.errors.append(f"crtsh: {exc.__class__.__name__}")
        bad(f"crt.sh request failed: {exc}")
        return

    found: set[str] = set()
    for entry in entries:
        # name_value can hold several newline-separated SANs per certificate
        for name in entry.get("name_value", "").splitlines():
            name = name.strip().lstrip("*.").lower()
            if name.endswith(domain) and DOMAIN_RE.match(name):
                found.add(name)

    report.subdomains = sorted(found)
    good(f"{len(found)} unique hostnames from {len(entries)} certificates")
    for name in report.subdomains[:25]:
        print(f"    {C.GREY}·{C.RESET} {name}")
    if len(report.subdomains) > 25:
        print(f"    {C.GREY}… {len(report.subdomains) - 25} more in the report{C.RESET}")


def resolve_subdomains(report: Report, limit: int = 50) -> None:
    """Resolve discovered hostnames to IPs so you know which ones are live."""
    if not report.subdomains:
        return
    info(f"Resolving up to {limit} discovered hostnames")
    live: dict[str, str] = {}
    for name in report.subdomains[:limit]:
        try:
            live[name] = socket.gethostbyname(name)
        except (socket.gaierror, socket.timeout):
            continue
    report.dns["resolved_subdomains"] = [f"{k} -> {v}" for k, v in live.items()]
    good(f"{len(live)} of {min(limit, len(report.subdomains))} hostnames resolve")


# --------------------------------------------------------------------------- #
#  Module 3 — Shodan
# --------------------------------------------------------------------------- #

def shodan_lookup(ip: str, report: Report, api_key: str | None) -> None:
    """
    Query Shodan for an IP.

    Two paths:
      * InternetDB (https://internetdb.shodan.io) — free, no key, no credits.
        Returns open ports, hostnames, CPEs, tags and CVEs.
      * Full API (https://api.shodan.io) — needs a key, returns banners,
        SSL details, geolocation, and per-service metadata.
    """
    info(f"Shodan lookup for {ip}")
    data: dict = {}

    try:
        r = requests.get(f"https://internetdb.shodan.io/{ip}",
                         headers={"User-Agent": USER_AGENT}, timeout=TIMEOUT)
        if r.status_code == 404:
            warn(f"{ip} has no InternetDB record (not scanned / not routable)")
        else:
            r.raise_for_status()
            data["internetdb"] = r.json()
    except requests.RequestException as exc:
        report.errors.append(f"shodan internetdb: {exc.__class__.__name__}")
        bad(f"InternetDB request failed: {exc}")

    if api_key:
        try:
            r = requests.get(f"https://api.shodan.io/shodan/host/{ip}",
                             params={"key": api_key},
                             headers={"User-Agent": USER_AGENT}, timeout=TIMEOUT)
            if r.status_code == 401:
                bad("Shodan API key rejected (401)")
                report.errors.append("shodan: invalid API key")
            elif r.status_code == 404:
                warn("No full-API record for this host")
            else:
                r.raise_for_status()
                full = r.json()
                data["api"] = {
                    "org": full.get("org"),
                    "isp": full.get("isp"),
                    "asn": full.get("asn"),
                    "country": full.get("country_name"),
                    "city": full.get("city"),
                    "os": full.get("os"),
                    "last_update": full.get("last_update"),
                    "ports": full.get("ports", []),
                    "vulns": list(full.get("vulns", []) or []),
                    "services": [
                        {
                            "port": s.get("port"),
                            "transport": s.get("transport"),
                            "product": s.get("product"),
                            "version": s.get("version"),
                            "banner": (s.get("data") or "")[:300],
                        }
                        for s in full.get("data", [])
                    ],
                }
        except requests.RequestException as exc:
            report.errors.append(f"shodan api: {exc.__class__.__name__}")
            bad(f"Shodan API request failed: {exc}")
    else:
        warn("No API key set — InternetDB only (export SHODAN_API_KEY for full data)")

    report.shodan[ip] = data

    idb = data.get("internetdb", {})
    if idb:
        good(f"ports      {idb.get('ports', [])}")
        good(f"hostnames  {idb.get('hostnames', [])}")
        good(f"tags       {idb.get('tags', [])}")
        if idb.get("vulns"):
            bad(f"vulns      {idb['vulns']}")
    api = data.get("api", {})
    if api:
        good(f"org        {api.get('org')} ({api.get('asn')})")
        good(f"location   {api.get('city')}, {api.get('country')}")


def targets_for_shodan(domain: str, report: Report, max_ips: int) -> list[str]:
    """Pick which IPs to send to Shodan: the apex A records first."""
    ips: list[str] = []
    for value in report.dns.get("A", []):
        ip = value.split()[-1]
        if ip not in ips:
            ips.append(ip)
    return ips[:max_ips]


# --------------------------------------------------------------------------- #
#  Module 4 — theHarvester wrapper
# --------------------------------------------------------------------------- #

def run_harvester(domain: str, report: Report, sources: str, limit: int) -> None:
    """
    Shell out to theHarvester and parse its JSON output.

    theHarvester scrapes search engines and public datasets for emails and
    hostnames. We ask it for JSON (-f) rather than parsing stdout, because
    stdout formatting changes between releases.
    """
    binary = shutil.which("theHarvester") or shutil.which("theharvester")
    if not binary:
        warn("theHarvester not found in PATH — skipping (sudo apt install theharvester)")
        report.errors.append("harvester: binary not found")
        return

    info(f"theHarvester ({sources})")
    outfile = Path(f"/tmp/harvester_{domain}_{int(time.time())}")
    cmd = [binary, "-d", domain, "-b", sources, "-l", str(limit), "-f", str(outfile)]
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=600)
        if proc.returncode != 0:
            report.errors.append(f"harvester: exit {proc.returncode}")
            warn(f"theHarvester exited {proc.returncode} — partial results possible")
    except subprocess.TimeoutExpired:
        report.errors.append("harvester: timed out after 600s")
        bad("theHarvester timed out")
        return

    json_path = outfile.with_suffix(".json")
    if not json_path.exists():
        warn("theHarvester produced no JSON output")
        return

    try:
        data = json.loads(json_path.read_text())
    except (json.JSONDecodeError, OSError) as exc:
        report.errors.append(f"harvester parse: {exc}")
        return

    report.harvester = {
        "emails": sorted(set(data.get("emails", []) or [])),
        "hosts": sorted(set(data.get("hosts", []) or [])),
        "ips": sorted(set(data.get("ips", []) or [])),
        "asns": sorted(set(data.get("asns", []) or [])),
    }
    good(f"{len(report.harvester['emails'])} emails, "
         f"{len(report.harvester['hosts'])} hosts")
    for email in report.harvester["emails"][:15]:
        print(f"    {C.GREY}·{C.RESET} {email}")

    # Merge harvester hostnames into the subdomain set
    merged = set(report.subdomains)
    for host in report.harvester["hosts"]:
        name = host.split(":")[0].strip().lower()
        if name.endswith(domain):
            merged.add(name)
    report.subdomains = sorted(merged)


# --------------------------------------------------------------------------- #
#  Module 5 — WHOIS
# --------------------------------------------------------------------------- #

INTERESTING_WHOIS = (
    "registrar", "creation date", "created", "updated date", "expiry",
    "expiration", "name server", "registrant", "org", "status", "dnssec",
)


def whois_lookup(target: str, report: Report) -> None:
    """Run the system whois client and keep the interesting lines."""
    if not shutil.which("whois"):
        warn("whois client not installed — skipping (sudo apt install whois)")
        report.errors.append("whois: binary not found")
        return
    info("WHOIS")
    try:
        proc = subprocess.run(["whois", target], capture_output=True,
                              text=True, timeout=30)
    except subprocess.TimeoutExpired:
        report.errors.append("whois: timed out")
        return

    keep = [
        line.strip() for line in proc.stdout.splitlines()
        if any(k in line.lower() for k in INTERESTING_WHOIS)
        and not line.strip().startswith(("%", "#", ">>>"))
    ]
    report.whois = "\n".join(dict.fromkeys(keep))       # dedupe, keep order
    for line in keep[:12]:
        good(line)


# --------------------------------------------------------------------------- #
#  Reporting
# --------------------------------------------------------------------------- #

def write_json(report: Report, outdir: Path) -> Path:
    path = outdir / f"{report.target}_osint.json"
    path.write_text(json.dumps(asdict(report), indent=2))
    return path


def write_markdown(report: Report, outdir: Path) -> Path:
    path = outdir / f"{report.target}_osint.md"
    lines = [
        f"# OSINT Report — `{report.target}`",
        "",
        f"- **Target type:** {report.target_type}",
        f"- **Collected:** {report.started_utc}",
        f"- **Modules run:** {', '.join(report.modules_run) or 'none'}",
        "- **Method:** passive collection from public datasets only",
        "",
    ]

    if report.dns:
        lines += ["## DNS records", "", "| Type | Value |", "|------|-------|"]
        for rtype, values in report.dns.items():
            if rtype == "resolved_subdomains":
                continue
            for value in values:
                lines.append(f"| {rtype} | `{value}` |")
        lines.append("")

    if report.subdomains:
        lines += [f"## Subdomains ({len(report.subdomains)})", ""]
        lines += [f"- `{s}`" for s in report.subdomains]
        lines.append("")

    if report.dns.get("resolved_subdomains"):
        lines += ["### Resolved hostnames", ""]
        lines += [f"- `{r}`" for r in report.dns["resolved_subdomains"]]
        lines.append("")

    if report.shodan:
        lines += ["## Shodan", ""]
        for ip, data in report.shodan.items():
            lines.append(f"### {ip}")
            idb = data.get("internetdb", {})
            if idb:
                lines += [
                    f"- Open ports: `{idb.get('ports', [])}`",
                    f"- Hostnames: `{idb.get('hostnames', [])}`",
                    f"- Tags: `{idb.get('tags', [])}`",
                    f"- CVEs: `{idb.get('vulns', [])}`",
                ]
            api = data.get("api", {})
            if api:
                lines += [
                    f"- Org: {api.get('org')} (ASN {api.get('asn')})",
                    f"- Location: {api.get('city')}, {api.get('country')}",
                    f"- Last seen: {api.get('last_update')}",
                ]
                if api.get("services"):
                    lines += ["", "| Port | Product | Version |",
                              "|------|---------|---------|"]
                    for svc in api["services"]:
                        lines.append(
                            f"| {svc.get('port')} | {svc.get('product') or '—'} "
                            f"| {svc.get('version') or '—'} |"
                        )
            lines.append("")

    if report.harvester:
        lines += ["## theHarvester", ""]
        if report.harvester.get("emails"):
            lines += [f"**Emails ({len(report.harvester['emails'])})**", ""]
            lines += [f"- `{e}`" for e in report.harvester["emails"]]
            lines.append("")

    if report.whois:
        lines += ["## WHOIS", "", "```", report.whois, "```", ""]

    if report.errors:
        lines += ["## Collection errors", ""]
        lines += [f"- {e}" for e in report.errors]
        lines.append("")

    lines += ["---", "",
              "*Generated by osint_recon.py — passive OSINT only. "
              "Run against authorised targets.*"]

    path.write_text("\n".join(lines))
    return path


# --------------------------------------------------------------------------- #
#  CLI
# --------------------------------------------------------------------------- #

def is_ip(value: str) -> bool:
    try:
        socket.inet_aton(value)
        return value.count(".") == 3
    except OSError:
        return False


def parse_args() -> argparse.Namespace:
    p = argparse.ArgumentParser(
        prog="osint_recon.py",
        description="Passive OSINT reconnaissance against an authorised target.",
        epilog="Example: ./osint_recon.py -t example.com --all -o reports/",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    p.add_argument("-t", "--target", required=True,
                   help="domain (example.com) or IPv4 address")
    p.add_argument("-o", "--output", default="reports",
                   help="output directory (default: reports)")
    p.add_argument("--all", action="store_true",
                   help="run every module")
    p.add_argument("--dns", action="store_true", help="DNS record enumeration")
    p.add_argument("--crtsh", action="store_true", help="CT-log subdomain enumeration")
    p.add_argument("--shodan", action="store_true", help="Shodan host lookup")
    p.add_argument("--harvester", action="store_true", help="run theHarvester")
    p.add_argument("--whois", action="store_true", help="WHOIS registration data")
    p.add_argument("--resolve", action="store_true",
                   help="resolve discovered subdomains to IPs")
    p.add_argument("--shodan-key", default=os.getenv("SHODAN_API_KEY"),
                   help="Shodan API key (default: $SHODAN_API_KEY)")
    p.add_argument("--harvester-sources", default="crtsh,duckduckgo,hackertarget",
                   help="comma-separated theHarvester sources")
    p.add_argument("--limit", type=int, default=200,
                   help="theHarvester result limit (default: 200)")
    p.add_argument("--max-ips", type=int, default=3,
                   help="max IPs to send to Shodan (default: 3)")
    p.add_argument("-q", "--quiet", action="store_true", help="suppress the banner")
    return p.parse_args()


def main() -> int:
    args = parse_args()
    target = args.target.strip().lower().rstrip(".")

    if not (DOMAIN_RE.match(target) or is_ip(target)):
        bad(f"'{target}' is not a valid domain or IPv4 address")
        return 2

    target_type = "ip" if is_ip(target) else "domain"

    # No module flags at all -> sensible passive default
    if not any([args.all, args.dns, args.crtsh, args.shodan,
                args.harvester, args.whois]):
        args.dns = args.crtsh = args.whois = True
        args.shodan = True

    if args.all:
        args.dns = args.crtsh = args.shodan = args.harvester = args.whois = True
        args.resolve = True

    if not args.quiet:
        banner(target)

    report = Report(
        target=target,
        target_type=target_type,
        started_utc=datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC"),
    )

    if target_type == "domain":
        if args.dns:
            dns_recon(target, report)
            report.modules_run.append("dns")
        if args.crtsh:
            crtsh_subdomains(target, report)
            report.modules_run.append("crtsh")
        if args.harvester:
            run_harvester(target, report, args.harvester_sources, args.limit)
            report.modules_run.append("harvester")
        if args.resolve:
            resolve_subdomains(report)
        if args.shodan:
            ips = targets_for_shodan(target, report, args.max_ips)
            if not ips:
                warn("No A records to feed Shodan — run with --dns")
            for ip in ips:
                shodan_lookup(ip, report, args.shodan_key)
            report.modules_run.append("shodan")
        if args.whois:
            whois_lookup(target, report)
            report.modules_run.append("whois")
    else:
        if args.shodan:
            shodan_lookup(target, report, args.shodan_key)
            report.modules_run.append("shodan")
        if args.whois:
            whois_lookup(target, report)
            report.modules_run.append("whois")
        if args.dns or args.crtsh or args.harvester:
            warn("dns/crtsh/harvester modules need a domain — skipped for an IP target")

    outdir = Path(args.output)
    outdir.mkdir(parents=True, exist_ok=True)
    json_path = write_json(report, outdir)
    md_path = write_markdown(report, outdir)

    print()
    good(f"JSON report      {json_path}")
    good(f"Markdown report  {md_path}")
    if report.errors:
        warn(f"{len(report.errors)} module error(s) recorded in the report")
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        print()
        bad("Interrupted by user")
        sys.exit(130)
