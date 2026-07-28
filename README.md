# osint-recon-tool

A modular passive OSINT reconnaissance tool in Python. Give it a domain or an IP
and it collects publicly available intelligence from Certificate Transparency
logs, DNS, Shodan, theHarvester, and WHOIS, then writes a structured JSON +
Markdown report.

Built as part of a self-directed cybersecurity lab program (Raspberry Pi 5 +
Kali Linux + TryHackMe).

## Why passive

Every module queries a **third party's** dataset rather than the target itself.
Nothing here sends packets to the target's infrastructure, so collection leaves
no trace in the target's logs. That distinction is the whole point of the
recon phase — you build a picture of the attack surface before you announce
yourself with a single Nmap SYN.

> **Authorised use only.** Run this against domains you own or have written
> permission to assess, and respect each API's terms of service.

## Modules

| Module | Source | What it gives you |
|--------|--------|-------------------|
| `--dns` | Recursive DNS | A, AAAA, MX, NS, TXT, CNAME, SOA records |
| `--crtsh` | crt.sh (CT logs) | Subdomains from every publicly trusted TLS cert |
| `--shodan` | Shodan InternetDB + API | Open ports, banners, CVEs, ASN, geolocation |
| `--harvester` | theHarvester | Emails, hostnames, IPs from search engines |
| `--whois` | System whois client | Registrar, dates, name servers, registrant org |
| `--resolve` | Local resolver | Which discovered hostnames are actually live |

## Install

```bash
git clone https://github.com/Sytrus101/osint-recon-tool.git
cd osint-recon-tool
python3 -m venv venv && source venv/bin/activate
pip install -r requirements.txt
chmod +x osint_recon.py
```

Optional system tooling (already present on Kali):

```bash
sudo apt install -y whois theharvester dnsutils
```

## Usage

```bash
# Default passive sweep (dns + crtsh + shodan + whois)
./osint_recon.py -t example.com

# Everything, including theHarvester and live-host resolution
./osint_recon.py -t example.com --all -o reports/

# Single IP
./osint_recon.py -t 93.184.216.34 --shodan --whois

# Full Shodan data instead of keyless InternetDB
export SHODAN_API_KEY="your_key_here"
./osint_recon.py -t example.com --shodan
```

### Flags

| Flag | Purpose |
|------|---------|
| `-t, --target` | Domain or IPv4 address (required) |
| `-o, --output` | Report directory (default `reports/`) |
| `--all` | Enable every module plus `--resolve` |
| `--shodan-key` | API key; falls back to `$SHODAN_API_KEY` |
| `--harvester-sources` | Comma-separated sources (default `crtsh,duckduckgo,hackertarget`) |
| `--limit` | theHarvester result cap (default 200) |
| `--max-ips` | How many resolved IPs to send to Shodan (default 3) |
| `-q, --quiet` | Suppress the banner |

## Output

Two files per run:

- `<target>_osint.json` — full structured data, easy to pipe into other tooling
- `<target>_osint.md` — human-readable report with tables, ready to paste into
  an engagement writeup

Collection failures are recorded in an `errors` field rather than crashing the
run, so a rate-limited API never costs you the rest of the data.

## Shodan: two tiers

`https://internetdb.shodan.io/<ip>` is free and needs no key. It returns open
ports, hostnames, tags, and CVE identifiers — enough for most recon. The full
API (`api.shodan.io`) adds service banners, TLS certificate details, ASN and
geolocation, and requires a key from your Shodan account. The tool uses
InternetDB always and layers the full API on top when a key is present.

## Roadmap

- [ ] Async DNS resolution for large subdomain sets
- [ ] `--diff` mode to compare two runs and flag new attack surface
- [ ] Optional HTML report output
- [ ] Wayback Machine URL harvesting

## License

MIT
