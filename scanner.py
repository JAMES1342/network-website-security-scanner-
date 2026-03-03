#!/usr/bin/env python3
"""
Website + Network Security Scanner (Beginner Friendly)

Features:
- Host discovery (optional ping-like TCP probe)
- TCP port scan (sockets) with concurrency
- Website checks:
  - HTTP status, redirects, basic fingerprint
  - Security headers audit (CSP, HSTS, X-Frame-Options, etc.)
  - TLS certificate info and expiry (best-effort)
  - Robots.txt / sitemap.xml presence
  - OPTIONS method check (allowed methods)
  - Common sensitive paths check (non-invasive GET)
- Report export: JSON (and optional simple HTML)

Safe-by-default:
- Allows only localhost/private networks unless --allow-public is set.
"""

from __future__ import annotations

import argparse  # reads command line arguments
import concurrent.futures as cf # scanning many ports
import datetime as dt 
import ipaddress # ip range checks
import json 
import os #directory creation for output files
import re #regex checks for server banners and URL scheme
import socket # TCP networking (port scanning)
import ssl #TLS certificate fetching and TLS protocol checks
import sys #error messages, exit codes
import time #scan duration measurement
from dataclasses import dataclass, asdict 
from typing import Dict, List, Optional, Tuple
from urllib.parse import urljoin, urlparse

import ssl
import socket
import datetime as dt

try:
    import requests #Tries to import requests (used for HTTP checks)
except ImportError:
    print("Missing dependency: requests\nInstall with: pip install requests", file=sys.stderr)
    sys.exit(1) #If not installed, it prints instructions and exits with code 1

DEFAULT_PORTS = [
    21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143, 443, 445, 465, 587,
    993, 995, 1433, 1521, 2049, 3306, 3389, 5432, 5900, 6379, 8080, 8443
]

COMMON_WEB_PATHS = [
    "/.env",
    "/.git/config",
    "/phpinfo.php",
    "/server-status",
    "/admin",
    "/login",
    "/wp-admin/",
    "/robots.txt",
    "/sitemap.xml"
] #Common sensitive URLs the scanner tries with safe GET

SECURITY_HEADERS = {
    "Strict-Transport-Security": "HSTS helps prevent SSL stripping.",
    "Content-Security-Policy": "CSP helps reduce XSS impact.",
    "X-Frame-Options": "Helps prevent clickjacking.",
    "X-Content-Type-Options": "Prevents MIME sniffing.",
    "Referrer-Policy": "Controls referrer leakage.",
    "Permissions-Policy": "Restricts powerful browser features.",
    "Cross-Origin-Opener-Policy": "Helps isolate browsing context.",
    "Cross-Origin-Resource-Policy": "Reduces cross-origin data leaks.",
    "Cross-Origin-Embedder-Policy": "Enables cross-origin isolation."
} #list of security headers

RISKY_SERVER_BANNERS = [
    # Not always bad, but can leak info
    re.compile(r".*\bApache/\d", re.I),
    re.compile(r".*\bnginx/\d", re.I),
    re.compile(r".*\bIIS/\d", re.I),
    re.compile(r".*\bPHP/\d", re.I),
] # Regex patterns to detect version-leaking headers

def is_private_or_localhost(host: str) -> bool:
    """Return True if host is localhost or within private/reserved ranges."""
    if host in ("localhost",):  # return True if host is safe localhost or private network else False
        return True
    try:
        ip = ipaddress.ip_address(host)
        return (
            ip.is_private
            or ip.is_loopback
            or ip.is_link_local
            or ip.is_reserved
        )
    except ValueError:
        # Not an IP: could be domain. Resolve and test A/AAAA.
        try:
            infos = socket.getaddrinfo(host, None)
            for info in infos:
                addr = info[4][0]
                ip = ipaddress.ip_address(addr)
                if not (
                    ip.is_private
                    or ip.is_loopback
                    or ip.is_link_local
                    or ip.is_reserved
                ):
                    return False
            return True if infos else False
        except Exception:
            # If we can't resolve, treat as not safe.
            return False

def parse_ports(port_str: str) -> List[int]: #converts text input like "22,80-90,443" into a sorted list of port integers.
    """
    Parse ports like:
    - "80,443,8080"
    - "1-1024"
    - "22,80-90,443"
    """
    ports: List[int] = []            #Initialize empty list ports.
    for part in port_str.split(","): #Split by comma.
        part = part.strip() #Strip whitespace.
        if not part:
            continue
        if "-" in part: #If - exists: treat as range: for port numbers
            a, b = part.split("-", 1) #split a-b 
            a_i, b_i = int(a), int(b) #convert to int
            if a_i > b_i: 
                a_i, b_i = b_i, a_i
            ports.extend(range(a_i, b_i + 1)) #extend with range(a, b+1)
        else:
            ports.append(int(part)) #append single port integer
    # Deduplicate and and filter to valid range 1–65535.
    ports = sorted(set(p for p in ports if 1 <= p <= 65535))
    return ports #Sort and return.

def expand_targets(target: str) -> List[str]:
    """
    Expand:
    - single IP: 192.168.1.10
    - CIDR: 192.168.1.0/24
    - hostname: example.local
    """
    target = target.strip()
    try:
        if "/" in target:
            net = ipaddress.ip_network(target, strict=False)
            return [str(ip) for ip in net.hosts()]
        else:
            ipaddress.ip_address(target)
            return [target]
    except ValueError:
        # hostname/domain
        return [target]

def tcp_connect_check(host: str, port: int, timeout: float) -> Tuple[bool, Optional[str]]:
    """TCP connect scan for a port. Returns (open?, banner?)."""
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(timeout)
    try:
        s.connect((host, port))
        banner = None
        try:
            # Very lightweight banner grab for common text services
            s.settimeout(0.7)
            s.sendall(b"\r\n")
            data = s.recv(1024)
            if data:
                banner = data.decode(errors="ignore").strip()
        except Exception:
            banner = None
        return True, banner
    except Exception:
        return False, None
    finally:
        try:
            s.close()
        except Exception:
            pass

def scan_host_ports(host: str, ports: List[int], timeout: float, workers: int) -> Dict:
    open_ports: List[Dict] = []

    def _scan(p: int):
        ok, banner = tcp_connect_check(host, p, timeout)
        if ok:
            return {"port": p, "state": "open", "banner": banner}
        return None

    with cf.ThreadPoolExecutor(max_workers=workers) as ex:
        for res in ex.map(_scan, ports):
            if res:
                open_ports.append(res)

    return {
        "host": host,
        "open_ports": sorted(open_ports, key=lambda x: x["port"]),
        "scanned_ports_count": len(ports),
    }

def make_session(user_agent: str, timeout: float, verify_tls: bool) -> requests.Session:
    sess = requests.Session()
    sess.headers.update({"User-Agent": user_agent})
    sess.verify = verify_tls
    sess.timeout = timeout  # not used by reques ts directly, we pass timeout per-call
    return sess

def get_tls_info(hostname: str, port: int = 443, timeout: float = 4.0) -> Dict:
    """
    Best-effort TLS certificate info without external deps.
    Works for typical SNI hosts.
    """
    info: Dict = {"enabled": False}
    ctx = ssl.create_default_context()
    try:
        with socket.create_connection((hostname, port), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=hostname) as ssock:
                cert = ssock.getpeercert()
                info["enabled"] = True
                info["subject"] = dict(x[0] for x in cert.get("subject", [])) if cert else {}
                info["issuer"] = dict(x[0] for x in cert.get("issuer", [])) if cert else {}
                info["notBefore"] = cert.get("notBefore")
                info["notAfter"] = cert.get("notAfter")
                # Parse expiry if present
                if cert.get("notAfter"):
                    try:
                        exp = dt.datetime.strptime(cert["notAfter"], "%b %d %H:%M:%S %Y %Z")
                        days_left = (exp - dt.datetime.utcnow()).days
                        info["days_until_expiry"] = days_left
                    except Exception:
                        pass
    except Exception as e:
        info["error"] = str(e)
    return info

def audit_security_headers(headers: Dict[str, str], url: str) -> Dict:
    missing = []
    present = {}
    for h, desc in SECURITY_HEADERS.items():
        if h in headers:
            present[h] = {"value": headers.get(h), "note": desc}
        else:
            missing.append({"header": h, "note": desc})

    findings = []
    server = headers.get("Server") or headers.get("X-Powered-By")
    if server:
        for rx in RISKY_SERVER_BANNERS:
            if rx.match(server):
                findings.append({
                    "type": "info_leak",
                    "detail": f"Server banner may reveal versions: {server}"
                })
                break

    # HSTS should only be evaluated for HTTPS
    parsed = urlparse(url)
    if parsed.scheme == "https" and "Strict-Transport-Security" not in headers:
        findings.append({
            "type": "missing_hsts",
            "detail": "HTTPS site without HSTS header."
        })

    return {"missing": missing, "present": present, "findings": findings}

def check_options_methods(sess: requests.Session, base_url: str, timeout: float) -> Dict:
    out: Dict = {"supported": False}
    try:
        r = sess.options(base_url, timeout=timeout, allow_redirects=True)
        allow = r.headers.get("Allow") or r.headers.get("Access-Control-Allow-Methods")
        out["supported"] = True
        out["status_code"] = r.status_code
        out["allow"] = allow
        if allow:
            risky = []
            for m in ["PUT", "DELETE", "TRACE", "CONNECT"]:
                if m in allow.upper():
                    risky.append(m)
            if risky:
                out["risk"] = f"Potentially risky methods allowed: {', '.join(risky)}"
    except Exception as e:
        out["error"] = str(e)
    return out

def check_common_paths(sess: requests.Session, base_url: str, timeout: float) -> List[Dict]:
    results = []
    for path in COMMON_WEB_PATHS:
        url = urljoin(base_url.rstrip("/") + "/", path.lstrip("/"))
        try:
            r = sess.get(url, timeout=timeout, allow_redirects=True)
            # Non-invasive heuristic:
            # 200 or 401/403 might indicate it exists.
            if r.status_code in (200, 401, 403):
                results.append({
                    "path": path,
                    "url": url,
                    "status_code": r.status_code,
                    "note": "Exists or is protected (worth reviewing)."
                })
        except Exception:
            continue
    return results
OWASP_TOP10_2021 = {
    "A01:2021 – Broken Access Control": [],
    "A02:2021 – Cryptographic Failures": [],
    "A03:2021 – Injection": [],
    "A04:2021 – Insecure Design": [],
    "A05:2021 – Security Misconfiguration": [],
    "A06:2021 – Vulnerable and Outdated Components": [],
    "A07:2021 – Identification and Authentication Failures": [],
    "A08:2021 – Software and Data Integrity Failures": [],
    "A09:2021 – Security Logging and Monitoring Failures": [],
    "A10:2021 – Server-Side Request Forgery (SSRF)": [],
}

def _cookie_flags_report(set_cookie_headers: List[str]) -> Dict:
    """
    Checks if cookies are missing HttpOnly, Secure, SameSite.
    Not perfect, but useful for beginner-level auditing.
    """
    findings = []
    for sc in set_cookie_headers:
        sc_low = sc.lower()
        missing = []
        if "httponly" not in sc_low:
            missing.append("HttpOnly")
        if "secure" not in sc_low:
            missing.append("Secure")
        if "samesite" not in sc_low:
            missing.append("SameSite")
        if missing:
            findings.append({
                "set_cookie": sc,
                "missing_flags": missing
            })
    return {"issues": findings, "count": len(findings)}

def _extract_set_cookie_headers(resp_headers: Dict[str, str]) -> List[str]:
    """
    requests merges headers, so multiple Set-Cookie can be tricky.
    We'll best-effort read 'Set-Cookie' if present.
    """
    sc = resp_headers.get("Set-Cookie")
    if not sc:
        return []
    # Best-effort split. Not perfect for commas inside Expires, but okay for simple cases.
    parts = [p.strip() for p in sc.split(",") if p.strip()]
    # If it looks like Expires=Wed, 21 Oct..., merging breaks splitting.
    # In that case, just return the whole header as one item.
    if any("expires=" in p.lower() and len(p) < 25 for p in parts):
        return [sc]
    return parts

def _check_cors_misconfig(headers: Dict[str, str]) -> Optional[Dict]:
    aco = headers.get("Access-Control-Allow-Origin")
    acc = headers.get("Access-Control-Allow-Credentials")
    if not aco:
        return None
    aco = aco.strip()
    if aco == "*":
        # wildcard is not always a bug, but risky for authenticated endpoints
        return {"risk": "CORS allows any origin (*)", "detail": "Review if sensitive endpoints are exposed cross-origin."}
    if acc and acc.lower().strip() == "true" and aco != "*":
        return {"risk": "CORS allows credentials", "detail": f"Credentials allowed for origin: {aco}. Verify this is intended."}
    return None

def build_owasp_top10_report(base_url: str, final_url: str, headers: Dict[str, str],
                            security_headers_audit: Dict, options_report: Dict,
                            tls_report: Dict, interesting_paths: List[Dict]) -> Dict:
    """
    Map scanner findings to OWASP Top 10 (2021).
    Keeps it readable for beginners.
    """
    owasp = {k: [] for k in OWASP_TOP10_2021.keys()}
    parsed = urlparse(final_url)

    # A02 Crypto Failures
    if parsed.scheme != "https":
        owasp["A02:2021 – Cryptographic Failures"].append({
            "severity": "High",
            "title": "Site not using HTTPS",
            "evidence": f"Final URL scheme is {parsed.scheme}"
        })
    if isinstance(tls_report, dict) and tls_report.get("enabled"):
        days = tls_report.get("days_until_expiry")
        if isinstance(days, int) and days <= 14:
            owasp["A02:2021 – Cryptographic Failures"].append({
                "severity": "Medium",
                "title": "TLS certificate close to expiry",
                "evidence": f"Days until expiry: {days}"
            })
    # HSTS missing on HTTPS is already in your security headers findings
    for f in security_headers_audit.get("findings", []):
        if f.get("type") == "missing_hsts":
            owasp["A02:2021 – Cryptographic Failures"].append({
                "severity": "Medium",
                "title": "Missing HSTS on HTTPS",
                "evidence": f.get("detail")
            })

    # A05 Security Misconfiguration
    missing = security_headers_audit.get("missing", [])
    if missing:
        owasp["A05:2021 – Security Misconfiguration"].append({
            "severity": "Medium",
            "title": "Missing recommended security headers",
            "evidence": [m["header"] for m in missing]
        })
    for f in security_headers_audit.get("findings", []):
        if f.get("type") == "info_leak":
            owasp["A05:2021 – Security Misconfiguration"].append({
                "severity": "Low",
                "title": "Server information disclosure via headers",
                "evidence": f.get("detail")
            })

    if options_report.get("risk"):
        owasp["A05:2021 – Security Misconfiguration"].append({
            "severity": "Medium",
            "title": "Risky HTTP methods may be enabled",
            "evidence": options_report.get("risk")
        })

    cors = _check_cors_misconfig(headers)
    if cors:
        owasp["A05:2021 – Security Misconfiguration"].append({
            "severity": "Medium",
            "title": "Potential CORS misconfiguration",
            "evidence": cors
        })

    # A01 Broken Access Control
    # If sensitive paths exist or are protected, mention it for review.
    if interesting_paths:
        owasp["A01:2021 – Broken Access Control"].append({
            "severity": "Info",
            "title": "Potential sensitive endpoints discovered",
            "evidence": [{"path": x["path"], "status_code": x["status_code"]} for x in interesting_paths]
        })

    # A07 Identification and Authentication Failures
    set_cookies = _extract_set_cookie_headers(headers)
    cookie_report = _cookie_flags_report(set_cookies) if set_cookies else {"issues": [], "count": 0}
    if cookie_report["count"] > 0:
        owasp["A07:2021 – Identification and Authentication Failures"].append({
            "severity": "Medium",
            "title": "Session cookies missing recommended flags",
            "evidence": cookie_report
        })
    # If login page is accessible over HTTP (only a hint)
    if parsed.scheme == "http" and any(p.get("path") in ("/login", "/admin", "/wp-admin/") for p in interesting_paths):
        owasp["A07:2021 – Identification and Authentication Failures"].append({
            "severity": "Medium",
            "title": "Authentication pages accessible over HTTP",
            "evidence": "Login/admin endpoints should be served over HTTPS."
        })

    # Not reliably testable categories in simple black-box scan
    for k, note in [
        ("A03:2021 – Injection", "Not safely testable in this beginner scanner. Requires controlled payload testing and context."),
        ("A04:2021 – Insecure Design", "Not detectable via black-box scanning. Requires architecture and threat modeling review."),
        ("A06:2021 – Vulnerable and Outdated Components", "Cannot reliably identify component versions externally. Use SBOM and dependency scanning."),
        ("A08:2021 – Software and Data Integrity Failures", "Partially testable with CI/CD and integrity controls review. Not covered here."),
        ("A09:2021 – Security Logging and Monitoring Failures", "Requires internal visibility and incident testing. Not covered here."),
        ("A10:2021 – Server-Side Request Forgery (SSRF)", "Requires app-specific endpoints and controlled testing. Not covered here."),
    ]:
        owasp[k].append({"severity": "Info", "title": "Manual verification required", "evidence": note})

    return owasp

def juice_shop_active_checks(sess: requests.Session, base_url: str, timeout: float) -> List[Dict]:
    """
    Beginner-friendly, low-impact checks tailored to OWASP Juice Shop.
    These checks avoid destructive actions and mainly confirm vulnerability indicators.
    """
    findings = []

    def safe_get(path: str):
        url = urljoin(base_url.rstrip("/") + "/", path.lstrip("/"))
        return sess.get(url, timeout=timeout, allow_redirects=True)

    # A01 Broken Access Control (indicator): direct access to admin-related endpoints
    # Juice Shop has API endpoints like /rest/admin and /api/... depending on version.
    for path in ["/rest/admin", "/api/Users", "/api/Administration"]:
        try:
            r = safe_get(path)
            if r.status_code == 200 and ("admin" in r.text.lower() or "users" in r.text.lower()):
                findings.append({
                    "owasp": "A01:2021 – Broken Access Control",
                    "severity": "High",
                    "title": "Potential broken access control (unauthenticated sensitive API access)",
                    "evidence": f"{path} returned 200 (should usually be protected)"
                })
        except Exception:
            pass

    # A03 Injection (indicator): error-based SQL injection test on search endpoint
    # Juice Shop often uses query parameter like /rest/products/search?q=...
    inj_payloads = ["' OR 1=1--", "\" OR 1=1--", "';--", "' OR '1'='1"]
    for p in inj_payloads:
        try:
            url = urljoin(base_url.rstrip("/") + "/", "rest/products/search")
            r = sess.get(url, params={"q": p}, timeout=timeout, allow_redirects=True)
            body = r.text.lower()
            # Look for common SQL error indicators (best-effort)
            if any(x in body for x in ["sql", "sqlite", "sequelize", "syntax error", "mysql", "postgres"]):
                findings.append({
                    "owasp": "A03:2021 – Injection",
                    "severity": "High",
                    "title": "Possible SQL injection (error-based indicator)",
                    "evidence": f"SQL-like error indicators seen for payload q={p}"
                })
                break
        except Exception:
            pass

    # A07 Identification/Auth failures (indicator): cookies missing flags
    # Try hitting the main page, then check Set-Cookie
    try:
        r = safe_get("/")
        set_cookie = r.headers.get("Set-Cookie", "")
        low = set_cookie.lower()
        missing = []
        if set_cookie:
            if "httponly" not in low:
                missing.append("HttpOnly")
            if "secure" not in low:
                missing.append("Secure")
            if "samesite" not in low:
                missing.append("SameSite")
        if missing:
            findings.append({
                "owasp": "A07:2021 – Identification and Authentication Failures",
                "severity": "Medium",
                "title": "Session cookies may be missing recommended flags",
                "evidence": f"Missing: {', '.join(missing)}"
            })
    except Exception:
        pass

    # A05 Misconfiguration (indicator): directory/file exposure already done via interesting_paths
    # Here we add a Juice Shop specific check for source maps (sometimes present)
    for path in ["/main-es2015.js.map", "/main.js.map", "/vendor.js.map"]:
        try:
            r = safe_get(path)
            if r.status_code == 200 and "sources" in r.text:
                findings.append({
                    "owasp": "A05:2021 – Security Misconfiguration",
                    "severity": "Medium",
                    "title": "Source map file exposed (can help attackers understand frontend code)",
                    "evidence": f"{path} returned 200"
                })
                break
        except Exception:
            pass

    # A02 Crypto failures (indicator): HTTP, missing HSTS already covered by passive scanner
    return findings

def tls_security_checks(host: str, port: int = 443, timeout: float = 4.0) -> Dict:
    """
    Best-effort TLS checks without external tools.
    Detects common SSL/TLS weaknesses:
    - Expired/near-expiry certificate
    - Weak protocol support (TLS 1.0/1.1) if server allows it
    - Very weak ciphers (limited visibility with stdlib)
    """
    out = {
        "host": host,
        "port": port,
        "certificate": {},
        "protocol_support": {},
        "vulnerabilities": []
    }

    # 1) Certificate details and expiry
    try:
        ctx = ssl.create_default_context()
        with socket.create_connection((host, port), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as ssock:
                cert = ssock.getpeercert()
                out["certificate"]["present"] = True
                out["certificate"]["subject"] = dict(x[0] for x in cert.get("subject", [])) if cert else {}
                out["certificate"]["issuer"] = dict(x[0] for x in cert.get("issuer", [])) if cert else {}
                out["certificate"]["notBefore"] = cert.get("notBefore")
                out["certificate"]["notAfter"] = cert.get("notAfter")
                out["certificate"]["cipher"] = ssock.cipher()

                if cert and cert.get("notAfter"):
                    try:
                        exp = dt.datetime.strptime(cert["notAfter"], "%b %d %H:%M:%S %Y %Z")
                        days_left = (exp - dt.datetime.utcnow()).days
                        out["certificate"]["days_until_expiry"] = days_left
                        if days_left < 0:
                            out["vulnerabilities"].append({
                                "id": "TLS_CERT_EXPIRED",
                                "severity": "High",
                                "title": "TLS certificate is expired",
                                "explanation": "An expired certificate breaks trust and allows attackers to intercept traffic more easily.",
                                "mitigation": "Renew the TLS certificate immediately and enable auto-renewal."
                            })
                        elif days_left <= 14:
                            out["vulnerabilities"].append({
                                "id": "TLS_CERT_NEAR_EXPIRY",
                                "severity": "Medium",
                                "title": "TLS certificate is close to expiry",
                                "explanation": "A soon-to-expire certificate can cause downtime and users may see security warnings.",
                                "mitigation": "Renew the certificate before expiry and monitor expiry dates."
                            })
                    except Exception:
                        pass
    except Exception as e:
        out["certificate"]["present"] = False
        out["certificate"]["error"] = str(e)
        return out

    # 2) Protocol support checks (best-effort)
    # Try handshakes with older TLS versions. If handshake succeeds, server supports them.
    def try_protocol(proto_name: str, proto_const) -> bool:
        try:
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            # Force minimum and maximum to the same version
            if hasattr(ctx, "minimum_version") and hasattr(ctx, "maximum_version"):
                ctx.minimum_version = proto_const
                ctx.maximum_version = proto_const
            else:
                return False  # old python, skip

            with socket.create_connection((host, port), timeout=timeout) as sock:
                with ctx.wrap_socket(sock, server_hostname=host) as ssock:
                    _ = ssock.version()
            return True
        except Exception:
            return False

    # Only run if Python supports TLSVersion
    if hasattr(ssl, "TLSVersion"):
        supports_tls10 = try_protocol("TLSv1.0", ssl.TLSVersion.TLSv1)
        supports_tls11 = try_protocol("TLSv1.1", ssl.TLSVersion.TLSv1_1)
        supports_tls12 = try_protocol("TLSv1.2", ssl.TLSVersion.TLSv1_2)
        supports_tls13 = try_protocol("TLSv1.3", ssl.TLSVersion.TLSv1_3)

        out["protocol_support"] = {
            "TLSv1.0": supports_tls10,
            "TLSv1.1": supports_tls11,
            "TLSv1.2": supports_tls12,
            "TLSv1.3": supports_tls13
        }

        if supports_tls10 or supports_tls11:
            out["vulnerabilities"].append({
                "id": "TLS_OLD_PROTOCOLS",
                "severity": "Medium",
                "title": "Server supports old TLS versions (TLS 1.0 or 1.1)",
                "explanation": "Older TLS versions have known weaknesses and are not recommended for secure websites.",
                "mitigation": "Disable TLS 1.0 and 1.1 and enforce TLS 1.2 or higher."
            })

        if not supports_tls12 and not supports_tls13:
            out["vulnerabilities"].append({
                "id": "TLS_WEAK_CONFIGURATION",
                "severity": "High",
                "title": "Server does not appear to support modern TLS (1.2 or 1.3)",
                "explanation": "Modern browsers and security standards require TLS 1.2+ for safe communication.",
                "mitigation": "Update server configuration to enable TLS 1.2 or TLS 1.3."
            })

    # Note: Deep checks like Heartbleed, POODLE, BEAST require active probing or external libs/tools.
    return out

def detect_server_tech(headers: Dict[str, str]) -> Dict:
    server = headers.get("Server", "")
    powered = headers.get("X-Powered-By", "")
    via = headers.get("Via", "")
    hints = []
    if server:
        hints.append(f"Server: {server}")
    if powered:
        hints.append(f"X-Powered-By: {powered}")
    if via:
        hints.append(f"Via: {via}")

    explanation = "The server header can reveal what software runs the website, which may help attackers target known issues."
    mitigation = "Hide or minimize version headers and keep server software updated."

    return {
        "server": server,
        "x_powered_by": powered,
        "via": via,
        "hints": hints,
        "explanation": explanation,
        "mitigation": mitigation
    }





def scan_website(url: str, timeout: float, user_agent: str, verify_tls: bool, profile: str = "passive") -> Dict:

    if not re.match(r"^https?://", url, re.I):
        url = "http://" + url

    sess = make_session(user_agent=user_agent, timeout=timeout, verify_tls=verify_tls)

    report: Dict = {"url": url, "reachable": False}

    try:
        r = sess.get(url, timeout=timeout, allow_redirects=True)
        report["reachable"] = True
        report["final_url"] = r.url
        report["status_code"] = r.status_code
        report["redirected"] = (r.url != url)
        report["headers"] = dict(r.headers)
        report["server_tech"] = detect_server_tech(report["headers"])

        report["security_headers"] = audit_security_headers(report["headers"], r.url)

        parsed = urlparse(r.url)
        if parsed.scheme == "https":
            host = parsed.hostname or ""
            report["tls"] = get_tls_info(host, port=parsed.port or 443, timeout=timeout)
        else:
            report["tls"] = {"enabled": False, "note": "Site is not using HTTPS (or you scanned http://)."}

                    # Extra TLS vulnerability checks (only if HTTPS)
        if parsed.scheme == "https" and parsed.hostname:
            report["tls_checks"] = tls_security_checks(parsed.hostname, port=parsed.port or 443, timeout=timeout)
        else:
            report["tls_checks"] = {"note": "TLS checks skipped because the site is not HTTPS."}

        report["options"] = check_options_methods(sess, r.url, timeout=timeout)
        report["interesting_paths"] = check_common_paths(sess, r.url, timeout=timeout)

        report["active_checks"] = []
        if getattr(args, "profile", "passive") == "juiceshop":
            report["active_checks"] = juice_shop_active_checks(sess, r.url, timeout=timeout)
         # OWASP Top 10 (2021) mapping based on detected findings
        report["owasp_top10_2021"] = build_owasp_top10_report(
            base_url=url,
            final_url=r.url,
            headers=report["headers"],
            security_headers_audit=report["security_headers"],
            options_report=report["options"],
            tls_report=report["tls"],
            interesting_paths=report["interesting_paths"],
            
        )

        




         # Merge active checks into OWASP report
        if report.get("active_checks"):
            for f in report["active_checks"]:
                cat = f.get("owasp")
                if cat and cat in report["owasp_top10_2021"]:
                    report["owasp_top10_2021"][cat].append({
                        "severity": f.get("severity", "Info"),
                        "title": f.get("title", ""),
                        "evidence": f.get("evidence", "")
                    })

    except requests.exceptions.SSLError as e:
        report["error"] = f"TLS/SSL error: {e}"
        report["hint"] = "Try --no-tls-verify for labs only (not recommended for real sites)."
    except Exception as e:
        report["error"] = str(e)

        report["owasp_top10_2021"] = build_owasp_top10_report(
            base_url=url,
            final_url=r.url,
            headers=report["headers"],
            security_headers_audit=report["security_headers"],
            options_report=report["options"],
            tls_report=report["tls"],
            interesting_paths=report["interesting_paths"],
        )

    return report

def save_report(data: Dict, out_path: str) -> None:
    os.makedirs(os.path.dirname(out_path) or ".", exist_ok=True)
    with open(out_path, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2, ensure_ascii=False)
def _sev_rank(sev: str) -> int:
    sev = (sev or "").lower()
    if sev == "high":
        return 3
    if sev == "medium":
        return 2
    if sev == "low":
        return 1
    return 0  # Info/Unknown

def build_simple_findings(website_report: Dict) -> List[Dict]:
    """
    Returns beginner-friendly one-liners with one-line mitigations.
    """
    findings = []

    final_url = website_report.get("final_url") or website_report.get("url") or ""
    headers = website_report.get("headers") or {}
    sec = website_report.get("security_headers") or {}
    tls = website_report.get("tls") or {}
    options = website_report.get("options") or {}
    paths = website_report.get("interesting_paths") or []

      # TLS / SSL vulnerabilities (from tls_checks)
    tls_checks = website_report.get("tls_checks") or {}
    if isinstance(tls_checks, dict):
        for v in tls_checks.get("vulnerabilities", []):
            findings.append({
                "danger": v.get("severity", "Info"),
                "issue": v.get(
                    "explanation",
                    v.get("title", "TLS/SSL configuration issue detected.")
                ),
                "mitigation": v.get(
                    "mitigation",
                    "Review TLS/SSL configuration and follow modern security guidelines."
                )
            })
    
    # Server technology disclosure
    server_tech = website_report.get("server_tech") or {}
    if isinstance(server_tech, dict):
        if server_tech.get("server") or server_tech.get("x_powered_by"):
            findings.append({
                "danger": "Low",
                "issue": server_tech.get(
                    "explanation",
                    "Server software information is exposed in HTTP headers."
                ),
                "mitigation": server_tech.get(
                    "mitigation",
                    "Hide or minimise server version headers and keep the server updated."
                )
            })

    # HTTPS / TLS
    if isinstance(tls, dict) and not tls.get("enabled"):
        findings.append({
            "danger": "High",
            "issue": "Website is not using HTTPS, so data can be intercepted on the network.",
            "mitigation": "Enable HTTPS with a valid TLS certificate and redirect all HTTP traffic to HTTPS."
        })
    else:
        days = tls.get("days_until_expiry")
        if isinstance(days, int) and days <= 14:
            findings.append({
                "danger": "Medium",
                "issue": f"TLS certificate is close to expiring (about {days} days left).",
                "mitigation": "Renew the TLS certificate before it expires and enable auto-renew if possible."
            })

    # Server banner leak
    server = headers.get("Server") or headers.get("X-Powered-By")
    if server:
        findings.append({
            "danger": "Low",
            "issue": f"Server reveals software details ({server}), which can help attackers.",
            "mitigation": "Hide or minimize server version headers and keep the server patched regularly."
        })

    # Missing security headers
    missing = sec.get("missing") or []
    if missing:
        missing_names = [m.get("header") for m in missing if m.get("header")]
        findings.append({
            "danger": "Medium",
            "issue": f"Security headers are missing ({', '.join(missing_names[:6])}{'...' if len(missing_names) > 6 else ''}).",
            "mitigation": "Add standard security headers (CSP, HSTS, X-Frame-Options, X-Content-Type-Options) in the web server or app config."
        })

    # Risky HTTP methods
    risk = options.get("risk")
    if risk:
        findings.append({
            "danger": "Medium",
            "issue": "Website may allow risky HTTP methods that can be abused.",
            "mitigation": "Disable unnecessary methods like PUT, DELETE, TRACE on the server unless explicitly required."
        })

    # Sensitive paths
    if paths:
        findings.append({
            "danger": "Medium",
            "issue": "Some sensitive or admin paths exist and should be reviewed for access control.",
            "mitigation": "Ensure admin and sensitive files are protected, require authentication, and are not publicly accessible."
        })

    # If nothing obvious
    if not findings:
        findings.append({
            "danger": "Low",
            "issue": "No obvious high-risk issues were detected by this basic scan.",
            "mitigation": "Run deeper authenticated testing and review application code, configuration, and dependencies."
        })

    # Sort by danger
    findings.sort(key=lambda x: _sev_rank(x.get("danger", "Info")), reverse=True)
    return findings

def flatten_owasp_findings(owasp: Dict) -> List[Dict]:
    """
    Flatten OWASP map into rows for a table.
    Only include real detected items, not 'Manual verification required'.
    """
    rows = []
    if not isinstance(owasp, dict):
        return rows

    for category, items in owasp.items():
        if not isinstance(items, list):
            continue
        for it in items:
            if not isinstance(it, dict):
                continue
            title = it.get("title", "")
            sev = it.get("severity", "Info")
            # Skip generic manual-only entries
            if "manual verification required" in title.lower():
                continue
            rows.append({
                "category": category,
                "severity": sev,
                "title": title,
                "evidence": it.get("evidence")
            })

    rows.sort(key=lambda r: _sev_rank(r.get("severity", "Info")), reverse=True)
    return rows

def compute_security_score(simple_findings: List[Dict], owasp_rows: List[Dict]) -> Dict:
    """
    Produce a simple security score and severity counts.
    The score is a heuristic for beginner-friendly reporting.
    """
    # Count severities from OWASP detected rows
    counts = {"High": 0, "Medium": 0, "Low": 0, "Info": 0}
    for r in owasp_rows:
        s = (r.get("severity") or "Info").title()
        if s not in counts:
            s = "Info"
        counts[s] += 1

    # If OWASP table empty, estimate from simple findings
    if sum(counts.values()) == 0:
        for f in simple_findings:
            s = (f.get("danger") or "Info").title()
            if s not in counts:
                s = "Info"
            counts[s] += 1

    # Heuristic penalty model
    penalty = counts["High"] * 25 + counts["Medium"] * 15 + counts["Low"] * 7 + counts["Info"] * 2
    score = max(0, min(100, 100 - penalty))

    label = "Good"
    if score < 40:
        label = "Poor"
    elif score < 70:
        label = "Average"

    return {"score": score, "label": label, "counts": counts}

PORT_SERVICE_MAP = {
    20: "FTP-Data",
    21: "FTP",
    22: "SSH",
    23: "Telnet",
    25: "SMTP",
    53: "DNS",
    67: "DHCP",
    68: "DHCP",
    69: "TFTP",
    80: "HTTP",
    110: "POP3",
    111: "RPCbind",
    123: "NTP",
    135: "MS RPC",
    139: "NetBIOS-SSN",
    143: "IMAP",
    161: "SNMP",
    389: "LDAP",
    443: "HTTPS",
    445: "SMB",
    465: "SMTPS",
    587: "SMTP (Submission)",
    636: "LDAPS",
    1433: "MSSQL",
    1521: "Oracle DB",
    2049: "NFS",
    3306: "MySQL",
    3389: "RDP",
    5432: "PostgreSQL",
    5900: "VNC",
    6379: "Redis",
    8080: "HTTP-Alt",
    8443: "HTTPS-Alt",
}

# Beginner-friendly risks. Keep 1-line risk + 1-line mitigation.
PORT_RISK_KB = {
    21:  ("High",   "FTP can expose usernames and data, especially if used without encryption.", "Disable FTP or use SFTP/FTPS with strong authentication."),
    22:  ("Medium", "SSH allows remote login, which attackers may brute force if weak credentials exist.", "Use strong keys, disable password login, and limit access by firewall."),
    23:  ("High",   "Telnet sends credentials in plain text and is unsafe.", "Disable Telnet and use SSH instead."),
    25:  ("Medium", "SMTP can be abused for spam or relay if misconfigured.", "Disable open relay and restrict who can send mail."),
    53:  ("Medium", "Open DNS can be abused for amplification or data leakage.", "Restrict DNS recursion and allow only trusted clients."),
    80:  ("Low",    "HTTP traffic can be sniffed if logins or sensitive data are used.", "Redirect to HTTPS and avoid sensitive actions on HTTP."),
    110: ("Medium", "POP3 can expose credentials if not encrypted.", "Use POP3S or disable if not needed."),
    135: ("Medium", "MS RPC is often targeted for Windows discovery and lateral movement.", "Restrict access to trusted subnets and keep Windows patched."),
    139: ("Medium", "NetBIOS can leak host info and is often targeted in Windows networks.", "Disable NetBIOS if not needed and block it at the firewall."),
    143: ("Medium", "IMAP can expose credentials if not encrypted.", "Use IMAPS or disable if not needed."),
    161: ("High",   "SNMP can leak device configs if community strings are weak.", "Disable SNMP or use SNMPv3 and restrict by IP."),
    389: ("Medium", "LDAP exposure can leak directory information.", "Restrict LDAP to internal networks and use LDAPS."),
    443: ("Low",    "HTTPS is usually safe, but outdated TLS or weak configs can still be risky.", "Use modern TLS (1.2+), strong ciphers, and valid certificates."),
    445: ("High",   "SMB exposure is a common ransomware and lateral movement entry point.", "Block SMB from untrusted networks and patch Windows and SMB."),
    1433:("High",   "Database ports exposed publicly can lead to data theft.", "Restrict DB access to app servers only and require strong auth."),
    3306:("High",   "MySQL exposed publicly can be attacked and brute forced.", "Allow only internal access and enforce strong authentication."),
    3389:("High",   "RDP exposed publicly is frequently brute forced and exploited.", "Use VPN, MFA, limit IPs, and disable if not required."),
    5432:("High",   "PostgreSQL exposed publicly increases risk of compromise.", "Restrict to internal networks and use strong auth."),
    5900:("High",   "VNC often lacks strong security and can be brute forced.", "Disable or put behind VPN and strong authentication."),
    6379:("High",   "Redis exposed publicly is frequently compromised.", "Bind to localhost, require auth, and restrict by firewall."),
    8080:("Medium", "Alternate HTTP ports may expose admin panels or test apps.", "Restrict access, add authentication, and prefer HTTPS."),
}

def port_to_service(port: int) -> str:
    return PORT_SERVICE_MAP.get(port, "Unknown service")

def port_to_risk(port: int) -> dict:
    sev, risk, fix = PORT_RISK_KB.get(
        port,
        ("Low", "Open port may expose a service that increases attack surface.", "Close unused ports and restrict access using a firewall.")
    )
    return {"severity": sev, "risk": risk, "mitigation": fix}

def compute_network_score(open_ports: list) -> dict:
    """
    Simple scoring: High -25, Medium -15, Low -7 each.
    """
    counts = {"High": 0, "Medium": 0, "Low": 0}
    for p in open_ports:
        sev = (p.get("severity") or "Low").title()
        if sev not in counts:
            sev = "Low"
        counts[sev] += 1

    penalty = counts["High"] * 25 + counts["Medium"] * 15 + counts["Low"] * 7
    score = max(0, min(100, 100 - penalty))

    label = "Good"
    if score < 40:
        label = "Poor"
    elif score < 70:
        label = "Average"

    return {"score": score, "label": label, "counts": counts}

def render_network_html_report(full_report: dict) -> str:
    """
    Beginner-friendly HTML report for network scan results.
    Expects the main JSON report that contains 'meta' and 'network_scan'.
    """
    now_utc = dt.datetime.now(dt.timezone.utc).isoformat()

    meta = full_report.get("meta", {}) if isinstance(full_report, dict) else {}
    scans = full_report.get("network_scan", []) if isinstance(full_report, dict) else []

    # Flatten open ports for scoring and table
    table_rows = []
    all_open = []
    for host_entry in scans:
        host = host_entry.get("host", "unknown")
        for item in host_entry.get("open_ports", []):
            port = int(item.get("port", 0))
            service = port_to_service(port)
            risk = port_to_risk(port)
            row = {
                "host": host,
                "port": port,
                "service": service,
                "state": item.get("state", "open"),
                "banner": item.get("banner"),
                "severity": risk["severity"],
                "risk": risk["risk"],
                "mitigation": risk["mitigation"],
            }
            table_rows.append(row)
            all_open.append({"severity": row["severity"]})

    table_rows.sort(key=lambda r: ({"High": 0, "Medium": 1, "Low": 2}.get(r["severity"], 3), r["host"], r["port"]))

    score_info = compute_network_score(all_open)
    secure_pct = score_info["score"]
    risk_pct = 100 - secure_pct
    c = score_info["counts"]

    def esc(x):
        return str(x).replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")

    # Build HTML table
    if not table_rows:
        table_html = '<tr><td colspan="8" class="muted">No open ports detected for the scanned targets.</td></tr>'
    else:
        table_html = ""
        for r in table_rows:
            banner = r["banner"] if r["banner"] else ""
            table_html += f"""
            <tr>
              <td>{esc(r["host"])}</td>
              <td><b>{esc(r["port"])}</b></td>
              <td>{esc(r["service"])}</td>
              <td>{esc(r["state"])}</td>
              <td><code>{esc(banner)[:80]}</code></td>
              <td class="sev sev-{esc(r["severity"]).lower()}">{esc(r["severity"])}</td>
              <td>{esc(r["risk"])}</td>
              <td>{esc(r["mitigation"])}</td>
            </tr>
            """

    return f"""<!doctype html>
<html>
<head>
  <meta charset="utf-8">
  <title>Network Scan Report</title>
  <style>
    body {{ font-family: Arial, sans-serif; margin: 20px; max-width: 1200px; }}
    .row {{ display:flex; gap:14px; flex-wrap:wrap; }}
    .card {{ border:1px solid #ddd; border-radius:12px; padding:14px; flex:1; min-width: 320px; }}
    .muted {{ color:#666; }}
    table {{ width:100%; border-collapse:collapse; }}
    th, td {{ border-bottom:1px solid #eee; padding:10px; text-align:left; vertical-align:top; }}
    th {{ background:#fafafa; }}
    code {{ background:#f5f5f5; padding:2px 6px; border-radius:6px; }}
    .sev {{ font-weight:800; }}
    .sev-high {{ color:#b00020; }}
    .sev-medium {{ color:#b26a00; }}
    .sev-low {{ color:#1b5e20; }}
    .pill {{ display:inline-block; padding:6px 10px; border-radius:999px; background:#f5f5f5; margin-right:8px; }}
    .pie-wrap {{ display:flex; gap:16px; align-items:center; flex-wrap:wrap; }}
    .pie {{
      width: 160px; height: 160px; border-radius: 50%;
      background: conic-gradient(#2e7d32 0 {secure_pct}%, #b00020 {secure_pct}% 100%);
      border: 1px solid #ddd;
    }}
  </style>
</head>
<body>
  <h1>Network Scan Report</h1>
  <div class="muted">Generated (UTC): {esc(now_utc)}</div>

  <div class="row" style="margin-top:14px;">
    <div class="card">
      <h2>Scan Summary</h2>
      <div>
        <span class="pill">Target input: <b>{esc(meta.get("target_input",""))}</b></span>
        <span class="pill">Targets: <b>{esc(meta.get("targets_count",""))}</b></span>
        <span class="pill">Ports scanned: <b>{esc(meta.get("ports_count",""))}</b></span>
      </div>
      <div style="margin-top:10px;" class="muted">
        Only scan systems you own or have explicit permission to test.
      </div>
    </div>

    <div class="card">
      <h2>Security Score</h2>
      <div class="pie-wrap">
        <div class="pie" title="Secure {secure_pct}% | Risk {risk_pct}%"></div>
        <div>
          <div style="font-size:30px; font-weight:900;">{secure_pct}/100</div>
          <div class="muted">Overall rating: <b>{esc(score_info["label"])}</b></div>
          <div style="margin-top:10px;">
            <div><span class="sev sev-high">High:</span> {c["High"]}</div>
            <div><span class="sev sev-medium">Medium:</span> {c["Medium"]}</div>
            <div><span class="sev sev-low">Low:</span> {c["Low"]}</div>
          </div>
          <div class="muted" style="margin-top:10px;">
            Score is a simple heuristic, not a guarantee of safety.
          </div>
        </div>
      </div>
    </div>
  </div>

  <div class="card" style="margin-top:14px;">
    <h2>Open Ports and Risk (Beginner friendly)</h2>
    <table>
      <thead>
        <tr>
          <th>Host</th>
          <th>Port</th>
          <th>Service</th>
          <th>State</th>
          <th>Banner</th>
          <th>Severity</th>
          <th>Risk in one line</th>
          <th>Mitigation in one line</th>
        </tr>
      </thead>
      <tbody>
        {table_html}
      </tbody>
    </table>
  </div>

  <div class="card" style="margin-top:14px;">
    <h2>Raw JSON (technical)</h2>
    <pre style="background:#f5f5f5;padding:12px;border-radius:10px;overflow:auto;">{esc(json.dumps(full_report, indent=2, ensure_ascii=False))}</pre>
  </div>

</body>
</html>"""

def render_html_report(report: Dict) -> str:
    website = None
    if isinstance(report, dict):
        # support both styles: report["website_scan"] or a direct website report
        if "website_scan" in report:
            website = report.get("website_scan")
        elif "url" in report and "reachable" in report:
            website = report

    now_utc = dt.datetime.now(dt.timezone.utc).isoformat()

    if not isinstance(website, dict):
        # fallback: just dump raw json
        pretty = json.dumps(report, indent=2, ensure_ascii=False)
        return f"""<!doctype html>
<html><head><meta charset="utf-8"><title>Scan Report</title>
<style>body{{font-family:Arial;margin:20px}}pre{{background:#f5f5f5;padding:12px;border-radius:10px;overflow:auto}}</style>
</head><body>
<h1>Scan Report</h1>
<div>Generated: {now_utc}</div>
<pre>{pretty}</pre>
</body></html>"""

    # Build beginner-friendly content
    simple = build_simple_findings(website)
    owasp = website.get("owasp_top10_2021", {})
    owasp_rows = flatten_owasp_findings(owasp)
    score_info = compute_security_score(simple, owasp_rows)

    # Pie chart using CSS conic-gradient
    secure_pct = score_info["score"]
    risk_pct = 100 - secure_pct

    # Severity counts for quick display
    c = score_info["counts"]
    def esc(x):
        return str(x).replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")

    url = website.get("url", "")
    final_url = website.get("final_url", "")
    reachable = website.get("reachable", False)
    status = website.get("status_code", "")

    # Build tables
    simple_rows_html = ""
    for f in simple:
        simple_rows_html += f"""
        <tr>
          <td class="sev sev-{esc(f.get('danger','Info')).lower()}">{esc(f.get('danger','Info'))}</td>
          <td>{esc(f.get('issue',''))}</td>
          <td>{esc(f.get('mitigation',''))}</td>
        </tr>
        """

    if not owasp_rows:
        owasp_rows_html = """
        <tr><td colspan="4" class="muted">No OWASP mapped issues detected by this basic scan.</td></tr>
        """
    else:
        owasp_rows_html = ""
        for r in owasp_rows:
            ev = r.get("evidence")
            ev_text = json.dumps(ev, ensure_ascii=False) if isinstance(ev, (dict, list)) else str(ev)
            owasp_rows_html += f"""
            <tr>
              <td>{esc(r.get('category',''))}</td>
              <td class="sev sev-{esc(r.get('severity','Info')).lower()}">{esc(r.get('severity','Info'))}</td>
              <td>{esc(r.get('title',''))}</td>
              <td><code>{esc(ev_text)[:180]}</code></td>
            </tr>
            """

    return f"""<!doctype html>
<html>
<head>
  <meta charset="utf-8">
  <title>Website Security Report</title>
  <style>
    body {{ font-family: Arial, sans-serif; margin: 20px; max-width: 1100px; }}
    .row {{ display: flex; gap: 14px; flex-wrap: wrap; }}
    .card {{ border: 1px solid #ddd; border-radius: 12px; padding: 14px; flex: 1; min-width: 320px; }}
    h1 {{ margin: 0 0 10px 0; }}
    .muted {{ color: #666; }}
    table {{ width: 100%; border-collapse: collapse; }}
    th, td {{ border-bottom: 1px solid #eee; padding: 10px; text-align: left; vertical-align: top; }}
    th {{ background: #fafafa; }}
    code {{ background: #f5f5f5; padding: 2px 6px; border-radius: 6px; }}
    .sev {{ font-weight: 700; }}
    .sev-high {{ color: #b00020; }}
    .sev-medium {{ color: #b26a00; }}
    .sev-low {{ color: #1b5e20; }}
    .sev-info {{ color: #2b2b2b; }}
    .pill {{ display: inline-block; padding: 6px 10px; border-radius: 999px; background: #f5f5f5; margin-right: 8px; }}
    .pie-wrap {{ display:flex; gap:16px; align-items:center; flex-wrap:wrap; }}
    .pie {{
      width: 160px; height: 160px; border-radius: 50%;
      background: conic-gradient(#2e7d32 0 {secure_pct}%, #b00020 {secure_pct}% 100%);
      border: 1px solid #ddd;
    }}
  </style>
</head>
<body>
  <h1>Website Security Report</h1>
  <div class="muted">Generated (UTC): {now_utc}</div>

  <div class="row" style="margin-top:14px;">
    <div class="card">
      <h2>Website Summary</h2>
      <div><span class="pill">Reachable: <b>{esc(reachable)}</b></span>
           <span class="pill">Status: <b>{esc(status)}</b></span></div>
      <div style="margin-top:8px;"><b>Scanned URL:</b> {esc(url)}</div>
      <div style="margin-top:6px;"><b>Final URL:</b> {esc(final_url)}</div>
    </div>

    <div class="card">
      <h2>Security Score</h2>
      <div class="pie-wrap">
        <div class="pie" title="Secure {secure_pct}% | Risk {risk_pct}%"></div>
        <div>
          <div style="font-size:30px; font-weight:800;">{secure_pct}/100</div>
          <div class="muted">Overall rating: <b>{esc(score_info["label"])}</b></div>
          <div style="margin-top:10px;">
            <div><span class="sev sev-high">High:</span> {c["High"]}</div>
            <div><span class="sev sev-medium">Medium:</span> {c["Medium"]}</div>
            <div><span class="sev sev-low">Low:</span> {c["Low"]}</div>
            <div><span class="sev sev-info">Info:</span> {c["Info"]}</div>
          </div>
          <div class="muted" style="margin-top:10px;">
            This score is a simple heuristic for beginner reporting, not a guarantee of safety.
          </div>
        </div>
      </div>
    </div>
  </div>

  <div class="card" style="margin-top:14px;">
    <h2>Simple Findings (One line + One line mitigation)</h2>
    <table>
      <thead>
        <tr>
          <th>Danger</th>
          <th>What it means</th>
          <th>How to fix it</th>
        </tr>
      </thead>
      <tbody>
        {simple_rows_html}
      </tbody>
    </table>
  </div>

  <div class="card" style="margin-top:14px;">
    <h2>OWASP Top 10 Table (Detected issues)</h2>
    <div class="muted" style="margin-bottom:10px;">
      This table lists only issues that were detected by the scanner. Some OWASP categories require manual testing.
    </div>
    <table>
      <thead>
        <tr>
          <th>OWASP Category</th>
          <th>Danger</th>
          <th>Finding</th>
          <th>Evidence (short)</th>
        </tr>
      </thead>
      <tbody>
        {owasp_rows_html}
      </tbody>
    </table>
  </div>

  <div class="card" style="margin-top:14px;">
    <h2>Raw JSON (for technical review)</h2>
    <pre style="background:#f5f5f5;padding:12px;border-radius:10px;overflow:auto;">{esc(json.dumps(website, indent=2, ensure_ascii=False))}</pre>
  </div>

</body>
</html>"""


def main():
    ap = argparse.ArgumentParser(
        description="Website + Network Security Scanner (Educational, safe by default)."
    )
    ap.add_argument("--target", required=True, help="Target host/IP/CIDR (e.g., 192.168.1.10 or 192.168.1.0/24 or localhost)")
    ap.add_argument("--ports", default=",".join(map(str, DEFAULT_PORTS)),
                    help="Ports like '80,443' or '1-1024' or mixed. Default: common ports.")
    ap.add_argument("--timeout", type=float, default=1.0, help="Socket/request timeout seconds (default: 1.0)")
    ap.add_argument("--workers", type=int, default=200, help="Thread workers for port scanning (default: 200)")
    ap.add_argument("--website", default=None, help="Website URL or hostname to scan (e.g., https://example.com)")
    ap.add_argument("--out", default="scan_report.json", help="Output JSON path (default: scan_report.json)")
    ap.add_argument("--html", default=None, help="Optional HTML report path (e.g., report.html)")
    ap.add_argument("--user-agent", default="EduScanner/1.0 (+educational use)", help="HTTP User-Agent")
    ap.add_argument("--no-tls-verify", action="store_true", help="Disable TLS verification (ONLY for labs)")
    ap.add_argument("--allow-public", action="store_true", help="Allow scanning public targets (dangerous, use with permission only)")
    ap.add_argument("--profile", default="passive", choices=["passive", "juiceshop"],
                help="Website scan profile: passive (default) or juiceshop (adds active checks).")
    ap.add_argument("--net-html", help="Write a beginner-friendly Network Scan HTML report to this path.")
    ap.add_argument("--net-html", help="Write Network Scan HTML report to this path")
    args = ap.parse_args()

    ports = parse_ports(args.ports)

    # Expand targets (CIDR -> hosts)
    targets = expand_targets(args.target)

    # Safety gate
    if not args.allow_public:
        for t in targets:
            if not is_private_or_localhost(t):
                print(
                    "Safety block: public scanning is disabled.\n"
                    "Use only localhost/private IPs, or add --allow-public if you have explicit permission.",
                    file=sys.stderr
                )
                sys.exit(2)

    started = time.time()
    report: Dict = {
        "meta": {
            "generated_utc": dt.datetime.utcnow().isoformat() + "Z",
            "target_input": args.target,
            "targets_count": len(targets),
            "ports_count": len(ports),
            "public_scanning_enabled": bool(args.allow_public),
        },
        "network_scan": [],
        "website_scan": None,
        
    }

    if args.net_html:
     html = render_network_html_report(report)
    with open(args.net_html, "w", encoding="utf-8") as f:
        f.write(html)
    print(f"Saved Network HTML report to: {args.net_html}")

    

    # Network scan
    for host in targets:
        host_result = scan_host_ports(host, ports, timeout=args.timeout, workers=args.workers)
        report["network_scan"].append(host_result)

    # Website scan
    if args.website:
        if not args.allow_public and not is_private_or_localhost(urlparse("http://" + args.website).hostname or args.website):
            # If they passed a domain and safety is on, this may resolve public
            # Still attempt to block unless allow_public
            print(
                "Safety block: website appears public. Use --allow-public only with permission.",
                file=sys.stderr
            )
            sys.exit(2)

        report["website_scan"] = scan_website(
            args.website,
            
            timeout=max(args.timeout, 2.0),
            user_agent=args.user_agent,
            verify_tls=(not args.no_tls_verify),
        )

    report["meta"]["duration_seconds"] = round(time.time() - started, 3)

    save_report(report, args.out)
    print(f"Saved JSON report to: {args.out}")

    if args.html:
        html = render_html_report(report)
        os.makedirs(os.path.dirname(args.html) or ".", exist_ok=True)
        with open(args.html, "w", encoding="utf-8") as f:
            f.write(html)
        print(f"Saved HTML report to: {args.html}")

if __name__ == "__main__":
    main()
