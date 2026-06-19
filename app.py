import os
import re
import shutil
import socket
import ssl
import subprocess
import tempfile
import xml.etree.ElementTree as ET
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone

import dns.resolver
import requests
import whois
from flask import Flask, abort, jsonify, request, send_from_directory

# Create the Flask app and serve static files from this project folder.
app = Flask(__name__, static_folder=".", static_url_path="")

# Scan the first 1000 TCP ports plus extra common admin/database ports.
EXTRA_PORTS = {
    1433,
    1521,
    1723,  # PPTP VPN
    2049,
    3306,
    3389,
    5000,
    5432,
    5601,
    5900,
    6379,
    8080,
    8443,
    9000,
    9200,
    9300,
    10000,
    11211,
    27017,
}
PORT_SCAN_LIST = sorted(set(range(1, 1001)) | EXTRA_PORTS)
# nmap targeted port list: first 1024 well-known ports + high-value extras above 1024.
NMAP_PORT_LIST = "1-1024," + ",".join(str(p) for p in sorted(EXTRA_PORTS) if p > 1024)

# Human-readable service names for the ports above.
SERVICE_MAP = {
    21: "ftp",
    22: "ssh",
    23: "telnet",
    25: "smtp",
    53: "dns",
    80: "http",
    111: "rpcbind",
    135: "msrpc",
    139: "netbios",
    110: "pop3",
    143: "imap",
    389: "ldap",
    443: "https",
    445: "smb",
    465: "smtps",
    587: "smtp-submission",
    993: "imaps",
    995: "pop3s",
    1433: "mssql",
    1521: "oracle",
    2049: "nfs",
    3306: "mysql",
    3389: "rdp",
    5000: "app-dev",
    5432: "postgresql",
    5601: "kibana",
    5900: "vnc",
    6379: "redis",
    8080: "http-alt",
    8443: "https-alt",
    9000: "admin-app",
    9200: "elasticsearch",
    9300: "elasticsearch-node",
    10000: "webmin",
    11211: "memcached",
    27017: "mongodb",
}

WHOIS_EMPTY_RESPONSE = {
    "registrar": None,
    "registered": None,
    "expires": None,
    "updated": None,
    "registrant_country": None,
    "privacy_protected": None,
    "nameservers": [],
    "domain_age_years": None,
    "source": "unavailable",
    "status": "WHOIS information not available",
    "raw_summary": [],
}

# Fallback subdomain guesses used with passive sources.
DEFAULT_SUBDOMAINS = [
    "www",
    "mail",
    "admin",
    "api",
    "app",
    "apps",
    "dev",
    "test",
    "portal",
    "cdn",
    "secure",
    "blog",
    "shop",
    "staging",
    "beta",
    "m",
    "mobile",
    "login",
    "account",
    "accounts",
    "auth",
    "sso",
    "vpn",
    "remote",
    "support",
    "help",
    "docs",
    "status",
    "dashboard",
    "panel",
    "cpanel",
    "webmail",
    "smtp",
    "imap",
    "pop",
    "ftp",
    "files",
    "assets",
    "static",
    "media",
    "images",
    "img",
    "download",
    "downloads",
    "store",
    "pay",
    "payments",
    "billing",
    "news",
    "forum",
    "community",
    "cloud",
    "edge",
    "gateway",
    "proxy",
    "monitor",
    "metrics",
    "grafana",
    "kibana",
    "jenkins",
    "git",
    "gitlab",
    "jira",
    "confluence",
    "db",
    "mysql",
    "postgres",
    "orion",
    "sirius",
    "zabbix",
    "marek",
    "www.orion",
    "www.marek",
]


# Function: normalize user input into a domain such as "example.com".
def normalize_domain(domain: str) -> str:
    """Clean user input so the scanner works with a plain domain name."""
    # Remove spaces and force lowercase so comparisons are consistent.
    domain = domain.strip().lower()
    # Remove http:// or https:// if the user typed a full URL.
    domain = re.sub(r"^https?://", "", domain)
    # Remove URL paths, keeping only the hostname part.
    domain = domain.split("/")[0]
    # Remove a trailing dot, because DNS names can sometimes include one.
    domain = domain.strip(".")
    return domain


# Function: format WHOIS or certificate dates for readable display.
def format_date(value):
    """Convert WHOIS/SSL date formats into YYYY-MM-DD for consistent display."""
    # Empty values stay empty in the API response.
    if not value:
        return None
    # Some WHOIS libraries return a list; use the first date.
    if isinstance(value, list):
        value = value[0]
    # Datetime objects can be formatted directly.
    if isinstance(value, datetime):
        return value.strftime("%Y-%m-%d")
    # String dates can come in multiple formats, so try several parsers.
    if isinstance(value, str):
        value = value.strip()
        if "T" in value and value.endswith("Z"):
            value = value[:-1] + "+00:00"
        try:
            parsed = datetime.fromisoformat(value)
            return parsed.strftime("%Y-%m-%d")
        except ValueError:
            for fmt in (
                "%d-%b-%Y",
                "%Y-%m-%d",
                "%Y.%m.%d",
                "%d.%m.%Y",
                "%Y-%m-%dT%H:%M:%S%z",
                "%Y-%m-%dT%H:%M:%S",
            ):
                try:
                    parsed = datetime.strptime(value, fmt)
                    return parsed.strftime("%Y-%m-%d")
                except ValueError:
                    continue
    return None


# Function: safely convert optional WHOIS fields into display text.
def safe_text(value):
    """Convert WHOIS values to strings without crashing on None or lists."""
    # Keep missing values as None so the frontend can show "--".
    if value is None:
        return None
    # Join list values, such as multiple nameservers or contacts.
    if isinstance(value, list):
        return ", ".join(str(item) for item in value if item)
    return str(value)


def whois_field(record, *names):
    """Read fields from python-whois objects or dict-like records."""
    for name in names:
        value = getattr(record, name, None)
        if value:
            return value
        if isinstance(record, dict):
            value = record.get(name)
            if value:
                return value
    return None


def calculate_domain_age(created: str | None) -> float | None:
    """Calculate domain age in years from a YYYY-MM-DD date string."""
    if not created:
        return None
    try:
        created_dt = datetime.fromisoformat(created)
        if created_dt.tzinfo is None:
            created_dt = created_dt.replace(tzinfo=timezone.utc)
        return round((datetime.now(timezone.utc) - created_dt).days / 365.25, 1)
    except ValueError:
        return None


def run_system_command(args: list[str], timeout: int = 20) -> dict:
    """Run an OSINT helper command and return clean stdout/stderr metadata."""
    if not args or not shutil.which(args[0]):
        return {
            "available": False,
            "returncode": None,
            "stdout": "",
            "stderr": f"{args[0] if args else 'command'} not installed",
        }
    try:
        proc = subprocess.run(
            args,
            capture_output=True,
            text=True,
            timeout=timeout,
        )
        return {
            "available": True,
            "returncode": proc.returncode,
            "stdout": proc.stdout or "",
            "stderr": proc.stderr or "",
        }
    except subprocess.TimeoutExpired as exc:
        return {
            "available": True,
            "returncode": None,
            "stdout": exc.stdout or "",
            "stderr": "Command timed out",
        }
    except Exception as exc:
        return {
            "available": True,
            "returncode": None,
            "stdout": "",
            "stderr": str(exc),
        }


def first_regex_value(text: str, patterns: list[str]) -> str | None:
    """Return the first useful WHOIS value that matches any pattern."""
    for pattern in patterns:
        match = re.search(pattern, text, flags=re.IGNORECASE | re.MULTILINE)
        if match:
            value = match.group(1).strip()
            if value:
                return value
    return None


def parse_whois_text(text: str) -> dict:
    """Extract common domain WHOIS fields from command-line WHOIS output."""
    if not text.strip():
        return {}

    registrar = first_regex_value(
        text,
        [
            r"^Registrar:\s*(.+)$",
            r"^Sponsoring Registrar:\s*(.+)$",
            r"^Registrar Name:\s*(.+)$",
        ],
    )
    created_raw = first_regex_value(
        text,
        [
            r"^Creation Date:\s*(.+)$",
            r"^Created(?: On)?:\s*(.+)$",
            r"^Registered(?: on)?:\s*(.+)$",
            r"^Domain Registration Date:\s*(.+)$",
        ],
    )
    expires_raw = first_regex_value(
        text,
        [
            r"^Registry Expiry Date:\s*(.+)$",
            r"^Registrar Registration Expiration Date:\s*(.+)$",
            r"^Expiration Date:\s*(.+)$",
            r"^Expiry Date:\s*(.+)$",
            r"^Expires(?: on)?:\s*(.+)$",
        ],
    )
    updated_raw = first_regex_value(
        text,
        [
            r"^Updated Date:\s*(.+)$",
            r"^Last Updated(?: On)?:\s*(.+)$",
            r"^Modified:\s*(.+)$",
        ],
    )
    country = first_regex_value(
        text,
        [
            r"^Registrant Country:\s*(.+)$",
            r"^Country:\s*(.+)$",
        ],
    )
    nameservers = sorted(
        {
            match.group(1).strip().lower().rstrip(".")
            for match in re.finditer(
                r"^(?:Name Server|Nameserver|nserver):\s*([^\s]+)",
                text,
                flags=re.IGNORECASE | re.MULTILINE,
            )
        }
    )
    privacy = None
    if re.search(
        r"privacy|redacted|data protected|domains by proxy|whoisguard",
        text,
        flags=re.IGNORECASE,
    ):
        privacy = True

    created = format_date(created_raw)
    age_years = None
    if created:
        try:
            created_dt = datetime.fromisoformat(created).replace(tzinfo=timezone.utc)
            age_years = round(
                (datetime.now(timezone.utc) - created_dt).days / 365.25, 1
            )
        except ValueError:
            age_years = None

    summary = []
    for line in text.splitlines():
        clean = line.strip()
        if re.match(
            r"^(Domain Name|Registrar|Creation Date|Registry Expiry Date|Expiration Date|Updated Date|Name Server|Registrant Country):",
            clean,
            flags=re.IGNORECASE,
        ):
            summary.append(clean)
        if len(summary) >= 12:
            break

    return {
        "registrar": registrar,
        "registered": created,
        "expires": format_date(expires_raw),
        "updated": format_date(updated_raw),
        "registrant_country": country,
        "privacy_protected": privacy,
        "nameservers": nameservers,
        "domain_age_years": age_years,
        "raw_summary": summary,
    }


def lookup_rdap_whois(domain: str) -> dict:
    """Use RDAP over HTTPS as a WHOIS-compatible fallback."""
    try:
        resp = requests.get(
            f"https://rdap.org/domain/{domain}",
            timeout=12,
            headers={"User-Agent": "Mozilla/5.0"},
        )
        if resp.status_code != 200:
            return {}
        data = resp.json()
    except Exception:
        return {}

    events = {}
    for event in data.get("events", []) or []:
        action = str(event.get("eventAction", "")).lower()
        date = format_date(event.get("eventDate"))
        if action and date:
            events[action] = date

    nameservers = sorted(
        {
            str(ns.get("ldhName", "")).lower().rstrip(".")
            for ns in data.get("nameservers", []) or []
            if ns.get("ldhName")
        }
    )

    registrar = None
    registrant_country = None
    for entity in data.get("entities", []) or []:
        roles = {str(role).lower() for role in entity.get("roles", [])}
        vcard = entity.get("vcardArray", [])
        props = vcard[1] if isinstance(vcard, list) and len(vcard) > 1 else []
        if "registrar" in roles and not registrar:
            for prop in props:
                if len(prop) >= 4 and prop[0] in ("fn", "org"):
                    registrar = safe_text(prop[3])
                    break
        if "registrant" in roles and not registrant_country:
            for prop in props:
                if len(prop) >= 4 and prop[0] == "adr" and isinstance(prop[3], list):
                    registrant_country = safe_text(prop[3][-1])
                    break

    notices_text = " ".join(
        " ".join(notice.get("description", []) or [])
        for notice in data.get("notices", []) or []
    )
    privacy = None
    if re.search(r"redacted|privacy|data protected", notices_text, re.IGNORECASE):
        privacy = True

    created = events.get("registration")
    return {
        "registrar": registrar,
        "registered": created,
        "expires": events.get("expiration"),
        "updated": events.get("last changed")
        or events.get("last update of rdap database"),
        "registrant_country": registrant_country,
        "privacy_protected": privacy,
        "nameservers": nameservers,
        "domain_age_years": calculate_domain_age(created),
        "raw_summary": [],
    }


def merge_missing(base: dict, fallback: dict) -> dict:
    """Fill missing fields in base from fallback without replacing real values."""
    merged = dict(base)
    for key, value in fallback.items():
        if key == "nameservers":
            existing = merged.get(key) or []
            if existing:
                merged[key] = existing
            else:
                merged[key] = sorted(
                    {
                        ns
                        for ns in (value or [])
                        if not str(ns).lower().endswith(".gtld-servers.net")
                    }
                )
        elif key == "raw_summary":
            merged[key] = value or merged.get(key) or []
        elif merged.get(key) in (None, "", []):
            merged[key] = value
    return merged


# Function: ping the domain once for simple network reachability.
def ping_domain(domain: str) -> dict:
    """Use the system ping command to check basic reachability and latency."""
    result = {"reachable": False, "latency_ms": None}
    if not shutil.which("ping"):
        return result

    try:
        # Use one packet and let Python enforce the timeout for macOS/Linux safety.
        proc = subprocess.run(
            ["ping", "-c", "1", domain],
            capture_output=True,
            text=True,
            timeout=5,
        )
    except Exception:
        return result

    output = f"{proc.stdout}\n{proc.stderr}"
    result["reachable"] = proc.returncode == 0
    match = re.search(r"time[=<]([0-9.]+)\s*ms", output)
    if match:
        try:
            result["latency_ms"] = round(float(match.group(1)), 2)
        except ValueError:
            result["latency_ms"] = None
    return result


# Function: resolve one hostname with system DNS and public DNS fallback.
def resolve_hostname(hostname: str) -> str | None:
    """Resolve a hostname to an IP using socket first, then DNS resolvers."""
    try:
        return socket.gethostbyname(hostname)
    except Exception:
        pass

    resolver_configs = []
    default_resolver = dns.resolver.Resolver()
    default_resolver.timeout = 3
    default_resolver.lifetime = 5
    resolver_configs.append(default_resolver)

    public_resolver = dns.resolver.Resolver(configure=False)
    public_resolver.nameservers = ["1.1.1.1", "8.8.8.8"]
    public_resolver.timeout = 3
    public_resolver.lifetime = 5
    resolver_configs.append(public_resolver)

    for resolver in resolver_configs:
        for rtype in ("A", "AAAA"):
            try:
                answer = resolver.resolve(hostname, rtype)
                for item in answer:
                    return item.to_text()
            except Exception:
                continue
    return None


# Function: collect public WHOIS registration data.
def query_whois(domain: str) -> dict:
    """Read public registration details such as registrar, dates, and nameservers."""
    whois_data = dict(WHOIS_EMPTY_RESPONSE)
    try:
        # Ask the WHOIS library for public registration records.
        record = whois.whois(domain)
    except Exception:
        record = None

    if record:
        # Normalize date fields into one date format.
        created = format_date(whois_field(record, "creation_date", "created"))
        expires = format_date(
            whois_field(record, "expiration_date", "expires", "expiry_date")
        )
        updated = format_date(whois_field(record, "updated_date", "updated"))
        age_years = calculate_domain_age(created)

        # Normalize nameserver values into a lowercase list.
        nameservers = []
        record_nameservers = whois_field(record, "name_servers", "nameservers")
        if record_nameservers:
            if isinstance(record_nameservers, list):
                nameservers = [
                    ns.strip().lower().rstrip(".") for ns in record_nameservers if ns
                ]
            else:
                nameservers = [str(record_nameservers).strip().lower().rstrip(".")]

        # Guess whether privacy protection is enabled from visible WHOIS fields.
        privacy = None
        registrar = whois_field(record, "registrar", "registrar_name")
        private_tags = (
            "whoisguard",
            "privacy",
            "domains by proxy",
            "contact privacy",
            "redacted",
        )
        if registrar and any(tag in str(registrar).lower() for tag in private_tags):
            privacy = True

        parsed_record = {
            "registrar": safe_text(registrar),
            "registered": created,
            "expires": expires,
            "updated": updated,
            "registrant_country": safe_text(
                whois_field(record, "country", "registrant_country")
            ),
            "privacy_protected": privacy,
            "nameservers": nameservers,
            "domain_age_years": age_years,
        }
        if any(
            parsed_record.get(key)
            for key in (
                "registrar",
                "registered",
                "expires",
                "updated",
                "registrant_country",
                "nameservers",
            )
        ):
            whois_data.update(parsed_record)
            whois_data["source"] = "python-whois"
            whois_data["status"] = "WHOIS information found"

    system_result = run_system_command(["whois", domain], timeout=25)
    if system_result["stdout"]:
        parsed = parse_whois_text(system_result["stdout"])
        whois_data = merge_missing(whois_data, parsed)
        if any(
            whois_data.get(key)
            for key in ("registrar", "registered", "expires", "updated", "nameservers")
        ):
            whois_data["source"] = (
                "python-whois+system-whois"
                if whois_data.get("source") == "python-whois"
                else "system-whois"
            )
            whois_data["status"] = "WHOIS information found"

    rdap_data = lookup_rdap_whois(domain)
    if rdap_data:
        whois_data = merge_missing(whois_data, rdap_data)
        if any(
            whois_data.get(key)
            for key in ("registrar", "registered", "expires", "updated", "nameservers")
        ):
            whois_data["source"] = (
                f"{whois_data['source']}+rdap"
                if whois_data.get("source") != "unavailable"
                else "rdap"
            )
            whois_data["status"] = "WHOIS information found"

    if not whois_data.get("nameservers"):
        try:
            ns_records = dns.resolver.resolve(domain, "NS", lifetime=5)
            whois_data["nameservers"] = sorted(
                {item.to_text().lower().rstrip(".") for item in ns_records}
            )
        except Exception:
            pass

    if whois_data.get("privacy_protected") is None and whois_data.get("registrar"):
        whois_data["privacy_protected"] = False

    return whois_data


# Function: collect DNS records from public DNS.
def query_dns(domain: str) -> list[dict]:
    """Collect common DNS records that reveal public domain infrastructure."""
    # Create a DNS resolver and set a short timeout for prototype speed.
    resolver = dns.resolver.Resolver()
    resolver.timeout = 5
    records = []
    # These record types reveal IPs, mail setup, nameservers, and TXT policies.
    for rtype in ("A", "AAAA", "MX", "NS", "TXT", "CNAME"):
        try:
            answer = resolver.resolve(domain, rtype, lifetime=6)
        except Exception:
            # Some record types may not exist; skip them quietly.
            continue
        for item in answer:
            # TXT and MX records need special formatting.
            if rtype == "TXT":
                value = " ".join(
                    x.decode() if isinstance(x, bytes) else str(x) for x in item.strings
                )
            elif rtype == "MX":
                value = f"{item.exchange.to_text()} (priority {item.preference})"
            else:
                value = item.to_text()
            records.append({"type": rtype, "value": value})
    return records


# Function: get geolocation and ASN details for an IP via ipinfo.io.
def lookup_ip_geolocation(ip: str) -> dict:
    """Query ipinfo.io for country, city, region, ASN, and ISP data."""
    try:
        resp = requests.get(
            f"https://ipinfo.io/{ip}/json",
            timeout=8,
            headers={"User-Agent": "Mozilla/5.0"},
        )
        if resp.status_code == 200:
            data = resp.json()
            org = data.get("org", "")
            asn = None
            isp = None
            if org:
                parts = org.split(" ", 1)
                if parts[0].startswith("AS"):
                    asn = parts[0]
                    isp = parts[1] if len(parts) > 1 else None
                else:
                    isp = org
            return {
                "asn": asn,
                "isp": isp or org or None,
                "country": data.get("country"),
                "city": data.get("city"),
                "region": data.get("region"),
                "hostname": data.get("hostname"),
                "org": org or None,
            }
    except Exception:
        pass
    return {}


# Function: resolve IP addresses and create basic hosting metadata.
def resolve_ip(domain: str, dns_records: list[dict]) -> dict:
    """Resolve the domain to IP addresses and build simple hosting metadata."""
    primary_ip = None
    ips = []
    ping_info = ping_domain(domain)
    nslookup_output = run_system_command(["nslookup", domain], timeout=10)
    traceroute_cmd = ["traceroute", "-m", "5", domain]
    if not shutil.which("traceroute") and shutil.which("tracepath"):
        traceroute_cmd = ["tracepath", "-m", "5", domain]
    traceroute_output = run_system_command(traceroute_cmd, timeout=12)
    try:
        # Ask the operating system resolver for IPv4/IPv6 addresses.
        answers = socket.getaddrinfo(
            domain, None, family=socket.AF_UNSPEC, type=socket.SOCK_STREAM
        )
        for item in answers:
            if item[4][0] not in ips:
                ips.append(item[4][0])
    except Exception:
        pass

    # If socket resolution fails, fall back to DNS A records already collected.
    if not ips:
        ips = [r["value"] for r in dns_records if r["type"] == "A"]

    # Use the first IP as the primary IP for display.
    if ips:
        primary_ip = ips[0]

    asn = None
    isp = None
    hosting_provider = None
    country = None
    city = None
    abuse_contact = None
    is_cdn = False
    is_shared = False
    reverse_dns = None
    ip_whois_lines = []

    geo_data = {}
    if primary_ip:
        try:
            reverse_dns = socket.gethostbyaddr(primary_ip)[0]
        except Exception:
            reverse_dns = None

        # Fetch geolocation via ipinfo.io for reliable country/city/ASN data.
        geo_data = lookup_ip_geolocation(primary_ip)

        ip_whois = run_system_command(["whois", primary_ip], timeout=10)
        ip_whois_text = ip_whois["stdout"]
        if ip_whois_text:
            asn = first_regex_value(
                ip_whois_text,
                [
                    r"^origin(?:AS)?:\s*(AS?\d+).*$",
                    r"^OriginAS:\s*(AS?\d+).*$",
                    r"^aut-num:\s*(AS?\d+).*$",
                ],
            )
            isp = first_regex_value(
                ip_whois_text,
                [
                    r"^OrgName:\s*(.+)$",
                    r"^org-name:\s*(.+)$",
                    r"^Organization:\s*(.+)$",
                    r"^owner:\s*(.+)$",
                    r"^descr:\s*(.+)$",
                ],
            )
            hosting_provider = first_regex_value(
                ip_whois_text,
                [
                    r"^NetName:\s*(.+)$",
                    r"^netname:\s*(.+)$",
                    r"^OrgName:\s*(.+)$",
                    r"^org-name:\s*(.+)$",
                ],
            )
            country = first_regex_value(ip_whois_text, [r"^Country:\s*(.+)$"])
            city = first_regex_value(ip_whois_text, [r"^City:\s*(.+)$"])
            abuse_contact = first_regex_value(
                ip_whois_text,
                [
                    r"^OrgAbuseEmail:\s*(.+)$",
                    r"^abuse-mailbox:\s*(.+)$",
                    r"^e-mail:\s*(.+)$",
                    r"^Email:\s*(.+)$",
                ],
            )
            for line in ip_whois_text.splitlines():
                clean = line.strip()
                if re.match(
                    r"^(OrgName|org-name|Organization|NetName|netname|OriginAS|origin|Country|City|OrgAbuseEmail|abuse-mailbox):",
                    clean,
                    flags=re.IGNORECASE,
                ):
                    ip_whois_lines.append(clean)
                if len(ip_whois_lines) >= 10:
                    break

        # Fill missing fields from ipinfo.io when whois parsing returned nothing.
        if not asn and geo_data.get("asn"):
            asn = geo_data["asn"]
        if not isp and geo_data.get("isp"):
            isp = geo_data["isp"]
        if not hosting_provider and geo_data.get("org"):
            hosting_provider = geo_data["org"]
        if not country and geo_data.get("country"):
            country = geo_data["country"]
        if not city and geo_data.get("city"):
            city = geo_data["city"]

        infra_text = " ".join(
            [
                domain,
                reverse_dns or "",
                isp or "",
                hosting_provider or "",
                " ".join(r["value"] for r in dns_records),
            ]
        ).lower()
        cdn_keywords = (
            "cloudflare",
            "akamai",
            "fastly",
            "cloudfront",
            "edgekey",
            "edgesuite",
            "cdn",
            "google",
            "azure",
            "amazon",
        )
        is_cdn = any(keyword in infra_text for keyword in cdn_keywords)
        # Multiple resolved IPs can suggest load balancing or shared hosting.
        if len(ips) > 1:
            is_shared = True

    return {
        "primary_ip": primary_ip,
        "asn": asn,
        "isp": isp,
        "hosting_provider": hosting_provider,
        "country": country,
        "region": geo_data.get("region"),
        "city": city,
        "abuse_contact": abuse_contact,
        "is_cdn": is_cdn,
        "is_shared_hosting": is_shared,
        "ping_reachable": ping_info["reachable"],
        "ping_latency_ms": ping_info["latency_ms"],
        "all_ips": ips,
        "reverse_dns": reverse_dns,
        "nslookup": nslookup_output["stdout"].strip().splitlines()[:14],
        "traceroute": traceroute_output["stdout"].strip().splitlines()[:14],
        "ip_whois_summary": ip_whois_lines,
    }


# Function: fetch HTTPS headers from the domain homepage.
def fetch_security_headers(domain: str) -> dict:
    """Request the HTTPS homepage and capture security-related response headers."""
    headers = {}
    try:
        # Use a browser-like User-Agent because some sites block default clients.
        resp = requests.get(
            f"https://{domain}", timeout=10, headers={"User-Agent": "Mozilla/5.0"}
        )
        # Lowercase header names so later checks are case-insensitive.
        headers = {k.lower(): v for k, v in resp.headers.items()}
    except Exception:
        # If HTTPS is unreachable, keep empty headers.
        pass
    return headers


# Function: inspect SSL/TLS certificate and related security headers.
def check_ssl_certificate(domain: str, headers: dict) -> dict:
    """Inspect the public TLS certificate and combine it with HTTPS header checks."""
    # Default response structure. Missing fields remain None or False.
    cert_data = {
        "issuer": None,
        "subject": None,
        "valid_from": None,
        "valid_to": None,
        "days_remaining": None,
        "wildcard": False,
        "protocol": None,
        "ocsp_stapling": False,
        "hsts": False,
        "csp": False,
        "status": "No HTTPS certificate detected",
    }

    # Default SSL context validates certificates.
    ctx = ssl.create_default_context()

    try:
        # Connect to HTTPS port 443 and wrap the socket with TLS.
        with socket.create_connection((domain, 443), timeout=10) as sock:
            with ctx.wrap_socket(sock, server_hostname=domain) as ssock:
                # Read certificate and TLS connection details.
                cert = ssock.getpeercert()
                if not cert:
                    cert = decode_binary_certificate(ssock)
                cert_data["protocol"] = ssock.version() or "TLSv1.2"
                cert_data["ocsp_stapling"] = bool(getattr(ssock, "ocsp_response", None))

            if cert:
                # Parse issuer, subject, dates, wildcard status, and expiry.
                populate_certificate_fields(cert_data, cert)
                cert_data["status"] = "Certificate found"
    except ssl.SSLCertVerificationError:
        # If verification fails, still try to read the certificate for reporting.
        cert_data.update(fetch_unverified_certificate(domain))
        cert_data["status"] = (
            "Certificate present but not trusted"
            if cert_data.get("issuer")
            else "Certificate not readable"
        )
    except Exception:
        # Other TLS failures are treated as missing certificate data.
        pass

    # Convert selected security headers into booleans for scoring and display.
    cert_data["hsts"] = "strict-transport-security" in headers
    cert_data["csp"] = "content-security-policy" in headers
    return cert_data


# Function: read a certificate even when normal validation fails.
def fetch_unverified_certificate(domain: str) -> dict:
    """Fallback certificate read for hosts with invalid or unverifiable TLS chains."""
    # Same structure as the normal certificate checker.
    data = {
        "issuer": None,
        "subject": None,
        "valid_from": None,
        "valid_to": None,
        "days_remaining": None,
        "wildcard": False,
        "protocol": None,
        "ocsp_stapling": False,
        "status": "Certificate not readable",
    }

    # Disable hostname and certificate validation only for this fallback read.
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE

    try:
        # Connect to port 443 and collect whatever certificate the server sends.
        with socket.create_connection((domain, 443), timeout=10) as sock:
            with ctx.wrap_socket(sock, server_hostname=domain) as ssock:
                data["protocol"] = ssock.version() or "TLSv1.2"
                data["ocsp_stapling"] = bool(getattr(ssock, "ocsp_response", None))
                cert = decode_binary_certificate(ssock)
                if cert:
                    populate_certificate_fields(data, cert)
                    data["status"] = "Certificate present but not trusted"
    except Exception:
        pass

    return data


# Function: convert a binary certificate into decoded certificate fields.
def decode_binary_certificate(ssock) -> dict | None:
    """Decode a binary DER certificate into Python's readable certificate format."""
    # DER is the binary certificate format returned by the socket.
    der_cert = ssock.getpeercert(binary_form=True)
    if not der_cert:
        return None

    # Python's test decoder expects a PEM file, so create a temporary file.
    pem_cert = ssl.DER_cert_to_PEM_cert(der_cert)
    cert_file = None
    try:
        with tempfile.NamedTemporaryFile("w", suffix=".pem", delete=False) as tmp:
            tmp.write(pem_cert)
            cert_file = tmp.name
        return ssl._ssl._test_decode_cert(cert_file)
    except Exception:
        return None
    finally:
        if cert_file:
            try:
                # Always delete the temporary certificate file.
                os.unlink(cert_file)
            except OSError:
                pass


# Function: make certificate issuer/subject data readable.
def format_cert_name(name_parts) -> str | None:
    """Flatten certificate issuer/subject fields into readable key=value text."""
    values = []
    for rdn in name_parts or []:
        for key, value in rdn:
            label = {
                "commonName": "CN",
                "countryName": "C",
                "organizationName": "O",
                "organizationalUnitName": "OU",
                "stateOrProvinceName": "ST",
                "localityName": "L",
            }.get(key, key)
            values.append(f"{label}={value}")
    return ", ".join(values) if values else None


# Function: extract useful certificate fields into cert_data.
def populate_certificate_fields(cert_data: dict, cert: dict) -> None:
    """Copy certificate fields into the API response and calculate expiry days."""
    # Issuer is the certificate authority; subject is the domain identity.
    cert_data["issuer"] = format_cert_name(cert.get("issuer"))
    cert_data["subject"] = format_cert_name(cert.get("subject"))

    # Parse certificate validity dates.
    valid_from = cert.get("notBefore")
    valid_to = cert.get("notAfter")
    if valid_from:
        cert_data["valid_from"] = parse_ssl_date(valid_from)
    if valid_to:
        cert_data["valid_to"] = parse_ssl_date(valid_to)
        try:
            # Days remaining helps detect certificates that expire soon.
            expires_dt = datetime.strptime(cert_data["valid_to"], "%Y-%m-%d")
            today = datetime.now(timezone.utc).replace(tzinfo=None)
            cert_data["days_remaining"] = max(0, (expires_dt - today).days)
        except Exception:
            cert_data["days_remaining"] = None

    # Wildcard certificates cover multiple subdomains, such as *.example.com.
    if cert_data["subject"] and "CN=*." in cert_data["subject"]:
        cert_data["wildcard"] = True

    altnames = cert.get("subjectAltName", ())
    if any(name.startswith("*.") for _type, name in altnames if _type == "DNS"):
        cert_data["wildcard"] = True


# Function: parse SSL date strings from common certificate formats.
def parse_ssl_date(date_str: str) -> str:
    """Parse common SSL certificate date formats."""
    for fmt in ("%b %d %H:%M:%S %Y %Z", "%Y%m%d%H%M%SZ", "%Y-%m-%dT%H:%M:%SZ"):
        try:
            return datetime.strptime(date_str, fmt).strftime("%Y-%m-%d")
        except ValueError:
            continue
    return None


# Function: check whether one endpoint exposes a TLS certificate on port 443.
def check_endpoint_certificate(hostname: str) -> dict:
    """Return a compact TLS status for live domains and subdomains."""
    data = {
        "has_certificate": False,
        "tls_status": "No HTTPS certificate detected",
        "tls_issuer": None,
    }

    ctx = ssl.create_default_context()
    try:
        with socket.create_connection((hostname, 443), timeout=2) as sock:
            with ctx.wrap_socket(sock, server_hostname=hostname) as ssock:
                cert = ssock.getpeercert()
                if not cert:
                    cert = decode_binary_certificate(ssock)
        if cert:
            issuer = format_cert_name(cert.get("issuer"))
            data.update(
                {
                    "has_certificate": True,
                    "tls_status": "Certificate found",
                    "tls_issuer": issuer,
                }
            )
    except ssl.SSLCertVerificationError:
        # A certificate exists but normal trust validation failed.
        cert_data = fetch_unverified_certificate(hostname)
        data.update(
            {
                "has_certificate": bool(cert_data.get("issuer")),
                "tls_status": (
                    "Certificate present but not trusted"
                    if cert_data.get("issuer")
                    else "Certificate not readable"
                ),
                "tls_issuer": cert_data.get("issuer"),
            }
        )
    except Exception:
        # No TCP/TLS response on 443, timeout, or HTTPS is not available.
        pass
    return data


# Function: summarize certificate coverage across the main domain and subdomains.
def build_endpoint_certificate_report(
    domain: str, ssl_data: dict, subdomains: list[dict]
) -> list[dict]:
    """Create one certificate status row per live endpoint."""
    endpoints = [
        {
            "endpoint": domain,
            "type": "root domain",
            "has_certificate": bool(ssl_data.get("issuer")),
            "tls_status": ssl_data.get("status")
            or (
                "Certificate found"
                if ssl_data.get("issuer")
                else "No HTTPS certificate detected"
            ),
            "tls_issuer": ssl_data.get("issuer"),
        }
    ]
    for subdomain in subdomains:
        endpoints.append(
            {
                "endpoint": subdomain["name"],
                "type": "subdomain",
                "has_certificate": bool(subdomain.get("has_certificate")),
                "tls_status": subdomain.get("tls_status", "TLS unknown"),
                "tls_issuer": subdomain.get("tls_issuer"),
            }
        )
    return endpoints


# Function: collect subdomains from public Certificate Transparency logs.
def lookup_crtsh_subdomains(domain: str) -> list[str]:
    """Use crt.sh JSON output to discover certificate-seen subdomains."""
    names = set()
    try:
        resp = requests.get(
            "https://crt.sh/",
            params={"q": f"%.{domain}", "output": "json"},
            timeout=12,
            headers={"User-Agent": "Mozilla/5.0"},
        )
        if resp.status_code != 200:
            return []
        for item in resp.json():
            raw_name = item.get("name_value", "")
            for name in raw_name.splitlines():
                clean = name.lower().strip().strip(".")
                clean = clean.replace("*.", "")
                if clean.endswith(domain) and clean != domain:
                    names.add(clean)
                if len(names) >= 120:
                    break
    except Exception:
        return []
    return sorted(names)


# Function: collect subdomains from HackerTarget's public hostsearch output.
def lookup_hackertarget_subdomains(domain: str) -> dict[str, str | None]:
    """Use HackerTarget hostsearch to collect subdomains and optional IP values."""
    results = {}
    try:
        resp = requests.get(
            "https://api.hackertarget.com/hostsearch/",
            params={"q": domain},
            timeout=12,
            headers={"User-Agent": "Mozilla/5.0"},
        )
        if resp.status_code != 200 or "error" in resp.text.lower():
            return {}
        for line in resp.text.splitlines():
            parts = [part.strip() for part in line.split(",")]
            if not parts:
                continue
            hostname = parts[0].lower().strip(".")
            ip_value = parts[1] if len(parts) > 1 and parts[1] != "N/A" else None
            if hostname.endswith(domain) and hostname != domain:
                results[hostname] = ip_value
            if len(results) >= 250:
                break
    except Exception:
        return {}
    return results


# Function: extract subdomain-like strings from any passive-source text.
def extract_subdomains_from_text(text: str, domain: str) -> list[str]:
    """Pull matching subdomain names from JSON, CSV, or HTML text."""
    pattern = rf"\b(?:[a-zA-Z0-9_-]+\.)+{re.escape(domain)}\b"
    names = {
        item.lower().strip(".").replace("*.", "") for item in re.findall(pattern, text)
    }
    return sorted(name for name in names if name != domain)


# Function: collect subdomains from Anubis public OSINT output.
def lookup_anubis_subdomains(domain: str) -> list[str]:
    """Use the public Anubis endpoint as another passive subdomain source."""
    try:
        resp = requests.get(
            f"https://jldc.me/anubis/subdomains/{domain}",
            timeout=12,
            headers={"User-Agent": "Mozilla/5.0"},
        )
        if resp.status_code != 200:
            return []
        names = resp.json()
        if isinstance(names, list):
            return sorted(
                {
                    str(name).lower().strip(".").replace("*.", "")
                    for name in names
                    if str(name).lower().strip(".").endswith(domain)
                    and str(name).lower().strip(".") != domain
                }
            )
    except Exception:
        return []
    return []


# Function: collect subdomains from RapidDNS page text.
def lookup_rapiddns_subdomains(domain: str) -> list[str]:
    """Use RapidDNS page text as a passive source when it is reachable."""
    try:
        resp = requests.get(
            f"https://rapiddns.io/subdomain/{domain}",
            params={"full": "1"},
            timeout=12,
            headers={"User-Agent": "Mozilla/5.0"},
        )
        if resp.status_code != 200:
            return []
        return extract_subdomains_from_text(resp.text, domain)
    except Exception:
        return []


# Function: check one possible subdomain.
def probe_subdomain(
    hostname: str, passive_ip: str | None = None, source: str = "wordlist"
) -> dict:
    """Resolve one subdomain and mark sensitive names such as admin/dev as risky."""
    # Names such as admin/dev/test can reveal sensitive systems.
    risky = any(
        token in hostname
        for token in (
            "admin",
            "dev",
            "test",
            "beta",
            "portal",
            "staging",
            "mail",
            "ftp",
            "secure",
        )
    )
    ip = None
    status = "dead"
    if passive_ip:
        ip = passive_ip
        status = "live"
    try:
        # If the hostname resolves to an IP, mark it as live.
        if not ip:
            ip = resolve_hostname(hostname)
            if ip:
                status = "live"
            else:
                raise socket.gaierror("hostname did not resolve")
    except Exception:
        # Keep passive discoveries visible even when they do not currently resolve.
        if source != "wordlist":
            status = "passive"
        else:
            ip = None
            status = "dead"
    result = {
        "name": hostname,
        "ip": ip,
        "status": status,
        "risky": risky,
        "source": source,
    }
    if status == "live":
        result.update(check_endpoint_certificate(hostname))
    return result


# Function: discover or guess subdomains.
def lookup_subdomains(domain: str) -> list[dict]:
    """Find live subdomains from subfinder, amass, passive OSINT, and DNS guesses."""
    candidates = {}

    def add_candidate(hostname: str, source: str, ip_value: str | None = None) -> None:
        hostname = hostname.lower().strip().strip(".")
        if not hostname.endswith(domain) or hostname == domain:
            return
        current = candidates.setdefault(hostname, {"sources": set(), "ip": None})
        current["sources"].add(source)
        if ip_value and not current["ip"]:
            current["ip"] = ip_value

    # Use subfinder when installed because it is fast and purpose-built for this.
    if shutil.which("subfinder"):
        try:
            proc = subprocess.run(
                ["subfinder", "-silent", "-d", domain],
                capture_output=True,
                text=True,
                timeout=70,
            )
            for line in proc.stdout.splitlines():
                candidate = line.strip()
                if candidate:
                    add_candidate(candidate, "subfinder")
                    if len(candidates) >= 180:
                        break
        except Exception:
            pass

    # Use amass when installed because it is better at passive enumeration.
    if shutil.which("amass"):
        try:
            proc = subprocess.run(
                ["amass", "enum", "-d", domain, "-o", "-"],
                capture_output=True,
                text=True,
                timeout=40,
            )
            for line in proc.stdout.splitlines():
                # Keep only valid subdomains for this domain.
                candidate = line.strip()
                if candidate:
                    add_candidate(candidate, "amass")
                    if len(candidates) >= 120:
                        break
        except Exception:
            pass

    # Certificate Transparency logs often reveal real HTTPS subdomains.
    for candidate in lookup_crtsh_subdomains(domain):
        add_candidate(candidate, "crt.sh")

    # HackerTarget can provide subdomain names and sometimes IP values.
    for candidate, ip_value in lookup_hackertarget_subdomains(domain).items():
        add_candidate(candidate, "hackertarget", ip_value)

    # Additional passive OSINT sources improve coverage for cached public names.
    for candidate in lookup_anubis_subdomains(domain):
        add_candidate(candidate, "anubis")
    for candidate in lookup_rapiddns_subdomains(domain):
        add_candidate(candidate, "rapiddns")

    # DNS guesses catch common names that may not appear in certificate logs.
    for prefix in DEFAULT_SUBDOMAINS:
        add_candidate(f"{prefix}.{domain}", "wordlist")

    # Keep scans responsive even if passive sources return many names.
    candidate_items = list(candidates.items())[:260]

    # Probe candidates concurrently and keep only live subdomains.
    results = []
    with ThreadPoolExecutor(max_workers=32) as executor:
        future_map = {
            executor.submit(
                probe_subdomain,
                hostname,
                meta["ip"],
                "+".join(sorted(meta["sources"])),
            ): hostname
            for hostname, meta in candidate_items
        }
        for future in as_completed(future_map):
            try:
                result = future.result()
            except Exception:
                continue
            # Only keep subdomains that currently resolve via DNS.
            if result["status"] == "live":
                results.append(result)

    results.sort(key=lambda item: item["name"])
    return results


# Function: assign simple risk labels to open services.
def classify_port_risk(port: int) -> str:
    """Assign a basic exposure severity for a reachable port."""
    # Low risk: encrypted/safe services
    low_risk_ports = {443, 465, 587, 993, 995}

    # Medium risk: common services that need monitoring
    medium_risk_ports = {22, 25, 53, 80, 8080, 1723, 8443, 5601, 5000, 9000}

    # High risk: unencrypted protocols, remote administration, file sharing, databases,
    # and caches frequently involved in data breaches due to misconfiguration
    high_risk_ports = {
        21,  # FTP
        23,  # Telnet
        110,  # POP3
        111,  # rpcbind (RPC enumeration + UDP amplification)
        135,  # MSRPC
        139,  # NetBIOS
        143,  # IMAP
        389,  # LDAP
        445,  # SMB
        1433,  # SQL Server
        1521,  # Oracle
        2049,  # NFS
        3306,  # MySQL
        3389,  # RDP
        5432,  # PostgreSQL
        5900,  # VNC
        6379,  # Redis (frequently breached when exposed)
        9200,  # Elasticsearch (frequently breached when exposed)
        9300,  # Elasticsearch Cluster
        10000,  # Webmin (full system admin, RCE history)
        11211,  # Memcached (frequently breached when exposed)
        27017,  # MongoDB
    }

    if port in low_risk_ports:
        return "low"
    if port in medium_risk_ports:
        return "medium"
    if port in high_risk_ports:
        return "high"
    return "low"


# Function: use nmap when installed for broader port discovery.
def scan_ports_with_nmap(domain: str) -> list[dict] | None:
    """Run nmap against all TCP ports and parse open services from XML output."""
    if not shutil.which("nmap"):
        return None

    try:
        proc = subprocess.run(
            [
                "nmap",
                "-Pn",
                "--top-ports",
                "20",
                "-T4",
                "--max-retries",
                "1",
                "-oX",
                "-",
                domain,
            ],
            capture_output=True,
            text=True,
            timeout=30,
        )
    except Exception:
        return None

    if proc.returncode not in (0, 1) or not proc.stdout.strip():
        return None

    results = []
    try:
        root = ET.fromstring(proc.stdout)
    except ET.ParseError:
        return None

    for port_el in root.findall(".//port"):
        state_el = port_el.find("state")
        # Include open, open|filtered, and filtered; skip only closed/empty.
        raw_state = state_el.get("state", "") if state_el is not None else ""
        if raw_state in ("closed", ""):
            continue
        try:
            port = int(port_el.get("portid", "0"))
        except ValueError:
            continue
        service_el = port_el.find("service")
        service = (
            service_el.get("name")
            if service_el is not None and service_el.get("name")
            else SERVICE_MAP.get(port, "unknown")
        )
        results.append(
            {
                "port": port,
                "service": service,
                "state": raw_state,
                "risk": classify_port_risk(port),
                "source": "nmap",
            }
        )
    return results


# Function: check one TCP port for the fallback scanner.
def check_tcp_port(ip: str, port: int) -> bool:
    """Return True when one TCP port accepts a connection. Expects a pre-resolved IP."""
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.settimeout(1.5)
            return sock.connect_ex((ip, port)) == 0
    except Exception:
        pass
    # Fallback: try IPv6
    try:
        with socket.socket(socket.AF_INET6, socket.SOCK_STREAM) as sock:
            sock.settimeout(1.5)
            return sock.connect_ex((ip, port, 0, 0)) == 0
    except Exception:
        return False


# Function: scan a list of common ports when nmap is unavailable.
def scan_ports_with_socket(ip: str) -> list[dict]:
    """Connect to common ports using a pre-resolved IP (avoids per-port DNS lookups)."""
    results = []
    with ThreadPoolExecutor(max_workers=150) as executor:
        future_map = {
            executor.submit(check_tcp_port, ip, port): port for port in PORT_SCAN_LIST
        }
        for future in as_completed(future_map):
            port = future_map[future]
            try:
                is_open = future.result()
            except Exception:
                is_open = False
            if is_open:
                results.append(
                    {
                        "port": port,
                        "service": SERVICE_MAP.get(port, "unknown"),
                        "state": "open",
                        "risk": classify_port_risk(port),
                        "source": "socket-1000",
                    }
                )
    results.sort(key=lambda item: item["port"])
    return results


# Function: scan ports with nmap first, then fall back to sockets.
def scan_ports(domain: str) -> list[dict]:
    """Find externally reachable ports using nmap when possible."""
    # Resolve the domain to IP once so both scanners use the IP directly.
    # This avoids ~1000 redundant DNS lookups in the socket scanner.
    try:
        target_ip = socket.gethostbyname(domain)
    except Exception:
        target_ip = domain

    nmap_results = scan_ports_with_nmap(target_ip)
    socket_results = scan_ports_with_socket(target_ip)
    merged = {}
    for item in (nmap_results or []) + socket_results:
        key = item["port"]
        if key not in merged:
            merged[key] = item
        else:
            existing = merged[key]
            # Only promote to "open" when nmap said "open|filtered" (genuinely uncertain)
            # and the socket scanner confirms a real connection.
            # Never override nmap's explicit "filtered" — OVH and similar hosts complete
            # the TCP handshake on firewalled ports, causing socket false-positives.
            if item["state"] == "open" and existing["state"] == "open|filtered":
                merged[key]["state"] = "open"
            if item["source"] not in merged[key]["source"]:
                merged[key]["source"] += f"+{item['source']}"
    # Sort: open → open|filtered → filtered, then by port number within each group.
    # Cap at 100 entries so the UI stays readable even for CDN hosts.
    state_order = {"open": 0, "open|filtered": 1, "filtered": 2}
    all_ports = sorted(
        merged.values(),
        key=lambda item: (state_order.get(item["state"], 3), item["port"]),
    )
    return all_ports[:100]


# Function: check email authentication records.
def parse_email_security(dns_records: list[dict]) -> dict:
    """Detect SPF and DMARC indicators from DNS TXT records."""
    # SPF and DMARC are usually published as TXT records.
    txt_entries = [r["value"].lower() for r in dns_records if r["type"] == "TXT"]
    spf = any("v=spf1" in txt for txt in txt_entries)
    dmarc = any("v=dmarc1" in txt or txt.startswith("_dmarc.") for txt in txt_entries)
    return {"spf": spf, "dmarc": dmarc}


# Function: combine scan results into scores and findings.
def compute_risk(
    whois_data: dict,
    subdomains: list[dict],
    ssl_data: dict,
    ports: list[dict],
    dns_records: list[dict],
    endpoint_certificates: list[dict],
) -> tuple[dict, list[dict]]:
    """Score public exposure signals and produce human-readable findings."""
    # Domain age: newer or unknown domains receive more suspicion points.
    age = whois_data.get("domain_age_years")
    if age is None:
        domain_age_score = 14
        note_age = "No reliable registration age available."
    elif age < 1:
        domain_age_score = 20
        note_age = "Recently registered domains have a larger attack surface."
    elif age < 3:
        domain_age_score = 12
        note_age = "Relatively young domain age increases reconnaissance risk."
    elif age < 5:
        domain_age_score = 6
        note_age = "Older domains usually have more stable infrastructure."
    else:
        domain_age_score = 2
        note_age = "Mature domain age suggests lower exposure risk."

    # Subdomain exposure: more live/risky subdomains means more visible surface.
    live_subs = [item for item in subdomains if item["status"] == "live"]
    risky_count = sum(1 for item in live_subs if item["risky"])
    if len(live_subs) >= 6 or risky_count >= 2:
        subdomain_score = 20
        note_sub = "Multiple live subdomains increase external reconnaissance risk."
    elif len(live_subs) >= 3:
        subdomain_score = 14
        note_sub = "Some exposed subdomains may reveal hidden services."
    elif len(live_subs) >= 1:
        subdomain_score = 8
        note_sub = "Limited subdomain exposure does not eliminate risk."
    else:
        subdomain_score = 2
        note_sub = "No live subdomains detected from visible DNS/resolution checks."

    # SSL/TLS: missing, expired, older, or weakly hardened HTTPS increases risk.
    ssl_score = 0
    ssl_notes = []
    endpoints_without_certs = [
        item["endpoint"]
        for item in endpoint_certificates
        if not item.get("has_certificate")
    ]
    if endpoints_without_certs:
        shown = ", ".join(endpoints_without_certs[:3])
        if len(endpoints_without_certs) > 3:
            shown += f", +{len(endpoints_without_certs) - 3} more"
        ssl_score = 15
        ssl_notes.append(f"No TLS certificate could be retrieved from: {shown}.")
    else:
        if (
            ssl_data.get("days_remaining") is None
            or ssl_data.get("days_remaining", 0) <= 0
        ):
            ssl_score += 15
            ssl_notes.append("TLS certificate is expired or invalid.")
        elif ssl_data.get("days_remaining", 0) < 30:
            ssl_score += 10
            ssl_notes.append("Certificate expires soon and may require renewal.")
        elif ssl_data.get("protocol", "").endswith("1.2"):
            ssl_score += 8
            ssl_notes.append("TLS 1.2 is supported; newer protocols are preferable.")
        else:
            ssl_score += 4
            ssl_notes.append(
                "TLS configuration appears modern but should still be monitored."
            )
        if not ssl_data.get("hsts"):
            ssl_score += 3
            ssl_notes.append(
                "Strict Transport Security is not present in HTTP response headers."
            )
        if not ssl_data.get("csp"):
            ssl_score += 2
            ssl_notes.append("Content Security Policy headers are absent.")

    # Open ports: each reachable service adds exposure; sensitive services add more.
    open_ports = [p for p in ports if p["state"] == "open"]
    if not open_ports:
        port_score = 2
        port_note = (
            "No externally open services were detected on the common probe ports."
        )
    else:
        port_score = min(
            20,
            5 + len(open_ports) * 4 + sum(4 for p in open_ports if p["risk"] == "high"),
        )
        port_note = f"{len(open_ports)} externally reachable port(s) discovered; more opens increase exposure."

    # Email security: SPF and DMARC reduce spoofing/phishing risk.
    email_sec = parse_email_security(dns_records)
    if not email_sec["spf"] and not email_sec["dmarc"]:
        email_score = 15
        email_note = "No SPF or DMARC records were found for email protection."
    elif not email_sec["spf"] or not email_sec["dmarc"]:
        email_score = 8
        email_note = "Partial email authentication is configured; gap remains."
    else:
        email_score = 2
        email_note = "Email security records are present; this reduces phishing risk."

    # The frontend uses this object to draw risk-factor bars.
    risk_factors = {
        "domain_age": {"score": domain_age_score, "max": 20, "note": note_age},
        "subdomain_exposure": {"score": subdomain_score, "max": 20, "note": note_sub},
        "ssl_tls": {
            "score": min(15, ssl_score),
            "max": 15,
            "note": " ".join(ssl_notes[:2]),
        },
        "open_ports": {"score": port_score, "max": 20, "note": port_note},
        "email_security": {"score": email_score, "max": 15, "note": email_note},
    }

    # Key findings turn raw signals into short explanations for the user.
    findings = []

    if whois_data.get("privacy_protected") is False:
        findings.append(
            {
                "severity": "medium",
                "title": "WHOIS privacy absent",
                "detail": "Registrant data is visible; this increases the external attack surface for social engineering.",
                "icon": "🔍",
            }
        )
    if ssl_data.get("days_remaining") is not None and ssl_data["days_remaining"] <= 30:
        findings.append(
            {
                "severity": "high" if ssl_data["days_remaining"] <= 10 else "medium",
                "title": "Certificate nearing expiration",
                "detail": f'TLS certificate expires in {ssl_data["days_remaining"]} days.',
                "icon": "⏰",
            }
        )
    if ssl_data.get("hsts") is False:
        findings.append(
            {
                "severity": "medium",
                "title": "HSTS header missing",
                "detail": "Strict Transport Security is not advertised by the web endpoint.",
                "icon": "⚠️",
            }
        )
    if len(open_ports) >= 3:
        findings.append(
            {
                "severity": "high",
                "title": "Multiple exposed services",
                "detail": f"{len(open_ports)} publicly reachable service ports were discovered.",
                "icon": "🛡️",
            }
        )
    if email_sec["spf"] and email_sec["dmarc"]:
        findings.append(
            {
                "severity": "info",
                "title": "Email authentication present",
                "detail": "SPF and DMARC records were detected in DNS.",
                "icon": "✅",
            }
        )
    else:
        findings.append(
            {
                "severity": "medium",
                "title": "Email security incomplete",
                "detail": "SPF or DMARC records are missing or incomplete.",
                "icon": "✉️",
            }
        )
    if len(live_subs) >= 1:
        findings.append(
            {
                "severity": "info",
                "title": "Live subdomains mapped",
                "detail": f"{len(live_subs)} live subdomain(s) were visible from DNS or probing.",
                "icon": "📡",
            }
        )

    while len(findings) < 4:
        findings.append(
            {
                "severity": "info",
                "title": "External footprint evaluated",
                "detail": "Only publicly visible data was used for this scan.",
                "icon": "🔎",
            }
        )

    return risk_factors, findings[:6]


def extract_cipher_grade(text: str) -> str | None:
    """Extract the weakest cipher grade letter from nmap ssl-enum-ciphers output."""
    match = re.search(r"least strength:\s*([A-F][-+]?)", text, re.IGNORECASE)
    if match:
        return match.group(1).upper()
    return None


def scan_ssl_with_nmap(domain: str) -> dict:
    """Run nmap ssl-cert and ssl-enum-ciphers scripts for deeper TLS analysis."""
    if not shutil.which("nmap"):
        return {"available": False, "output": "", "cipher_grade": None}
    result = run_system_command(
        [
            "nmap",
            "-Pn",
            "-p",
            "443",
            "--script",
            "ssl-cert,ssl-enum-ciphers",
            "-T4",
            "--host-timeout",
            "15s",
            domain,
        ],
        timeout=20,
    )
    raw = result.get("stdout", "")
    # Keep only the ssl-related script output lines for display.
    ssl_lines = []
    capture = False
    for line in raw.splitlines():
        stripped = line.strip()
        if stripped.startswith("| ssl-") or stripped.startswith("|_ssl-"):
            capture = True
        if capture:
            ssl_lines.append(line)
    # Only include output when ssl scripts actually ran; skip the nmap preamble
    # that appears when port 443 is simply closed.
    output = "\n".join(ssl_lines) if ssl_lines else ""
    # Detect whether port 443 is closed so the frontend can show a clear reason.
    port_443_closed = bool(re.search(r"443/tcp\s+closed", raw, re.IGNORECASE))
    port_443_filtered = (
        bool(re.search(r"443/tcp\s+filtered", raw, re.IGNORECASE))
        and not port_443_closed
    )
    return {
        "available": result.get("available", False),
        "output": output[:3000],
        "cipher_grade": extract_cipher_grade(raw),
        "port_443_closed": port_443_closed,
        "port_443_filtered": port_443_filtered,
    }


@app.route("/scan")
def scan():
    """Main API endpoint called by the frontend when the user scans a domain."""
    # Read the domain from /scan?domain=example.com.
    domain = request.args.get("domain", "")
    if not domain:
        abort(400, "Missing domain query parameter")

    # Sanitize the domain again on the backend for safety.
    domain = normalize_domain(domain)
    if not domain:
        abort(400, "Invalid domain value")

    # Phase 1: fast/dependent operations run sequentially.
    whois_data = query_whois(domain)
    dns_records = query_dns(domain)
    ip_info = resolve_ip(domain, dns_records)

    # Phase 2: three slow operations run concurrently to cut total scan time.
    ssl_data = None
    nmap_ssl = {}
    subdomains = []
    exposed_ports = []

    def _run_ssl():
        nonlocal ssl_data, nmap_ssl
        headers = fetch_security_headers(domain)
        ssl_data = check_ssl_certificate(domain, headers)
        nmap_ssl = scan_ssl_with_nmap(domain)

    def _run_subdomains():
        nonlocal subdomains
        subdomains = lookup_subdomains(domain)

    def _run_ports():
        nonlocal exposed_ports
        exposed_ports = scan_ports(domain)

    with ThreadPoolExecutor(max_workers=3) as pool:
        futures = [
            pool.submit(_run_ssl),
            pool.submit(_run_subdomains),
            pool.submit(_run_ports),
        ]
        for fut in as_completed(futures):
            try:
                fut.result()
            except Exception:
                pass

    if ssl_data is None:
        ssl_data = {
            "issuer": None,
            "subject": None,
            "valid_from": None,
            "valid_to": None,
            "days_remaining": None,
            "wildcard": False,
            "protocol": None,
            "ocsp_stapling": False,
            "hsts": False,
            "csp": False,
            "status": "No HTTPS certificate detected",
        }

    endpoint_certificates = build_endpoint_certificate_report(
        domain, ssl_data, subdomains
    )
    risk_factors, findings = compute_risk(
        whois_data,
        subdomains,
        ssl_data,
        exposed_ports,
        dns_records,
        endpoint_certificates,
    )

    # Send all scan results to the frontend as JSON.
    return jsonify(
        {
            "whois": whois_data,
            "dns": dns_records,
            "subdomains": subdomains,
            "ip_info": {
                "primary_ip": ip_info.get("primary_ip"),
                "asn": ip_info.get("asn"),
                "isp": ip_info.get("isp"),
                "hosting_provider": ip_info.get("hosting_provider"),
                "country": ip_info.get("country"),
                "region": ip_info.get("region"),
                "city": ip_info.get("city"),
                "abuse_contact": ip_info.get("abuse_contact"),
                "is_cdn": ip_info.get("is_cdn"),
                "is_shared_hosting": ip_info.get("is_shared_hosting"),
                "ping_reachable": ip_info.get("ping_reachable"),
                "ping_latency_ms": ip_info.get("ping_latency_ms"),
                "all_ips": ip_info.get("all_ips"),
                "reverse_dns": ip_info.get("reverse_dns"),
                "nslookup": ip_info.get("nslookup"),
                "traceroute": ip_info.get("traceroute"),
                "ip_whois_summary": ip_info.get("ip_whois_summary"),
            },
            "ssl": ssl_data,
            "nmap_ssl": nmap_ssl,
            "endpoint_certificates": endpoint_certificates,
            "exposed_ports": exposed_ports,
            "risk_factors": risk_factors,
            "findings": findings,
        }
    )


@app.route("/")
def index():
    """Serve the default dashboard page."""
    return send_from_directory(".", "osint_dashboard.html")


if __name__ == "__main__":
    # Start the local development server.
    app.run(host="0.0.0.0", port=8000)
