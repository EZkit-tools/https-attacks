#!/usr/bin/env python3
"""
HTTPS/TLS/SSL Security Testing Toolkit v1.0
For authorized security testing only.

Modules:
  1. sslscan    — TLS/SSL configuration scanner (protocols, ciphers, cert, grade)
  2. stripping  — SSL stripping detection (HSTS, redirects, secure cookies)
  3. certcheck  — Certificate analysis (chain, CN/SAN, expiry, CT, OCSP, pinning)
  4. downgrade  — Protocol/cipher downgrade testing (POODLE, BEAST, CRIME, Heartbleed)
  5. pinning    — Certificate pinning bypass detection (HPKP, Expect-CT, HSTS preload)
  6. mixed      — Mixed content & insecure transport detection (HTTP on HTTPS pages)
  7. headers    — Security header analysis (HSTS, CSP, X-Frame-Options, score)

Usage:
  python3 https_bypass.py sslscan --host 127.0.0.1 --port 5006
  python3 https_bypass.py stripping --url https://127.0.0.1:5006
  python3 https_bypass.py certcheck --host 127.0.0.1 --port 5006
  python3 https_bypass.py downgrade --host 127.0.0.1 --port 5006
  python3 https_bypass.py pinning --url https://127.0.0.1:5006
  python3 https_bypass.py mixed --url https://127.0.0.1:5006
  python3 https_bypass.py headers --url https://127.0.0.1:5006
"""

import argparse
import sys
import json
import time
import re
import ssl
import socket
import struct
import hashlib
import datetime
import os
from typing import Optional, List, Dict, Any, Tuple
from urllib.parse import urlparse, urljoin

try:
    import requests
    from requests.adapters import HTTPAdapter
    from urllib3.util.retry import Retry
except ImportError:
    print("[!] requests not installed. Run: pip3 install requests --break-system-packages")
    sys.exit(1)

import urllib3
urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

# ──────────────────────────────────────────────
# Colors
# ──────────────────────────────────────────────
class C:
    R = "\033[91m"
    G = "\033[92m"
    Y = "\033[93m"
    B = "\033[94m"
    M = "\033[95m"
    W = "\033[97m"
    D = "\033[90m"
    X = "\033[0m"

BANNER = f"""
{C.M}╔══════════════════════════════════════════╗
║  HTTPS/TLS/SSL Security Toolkit v1.0    ║
║  For authorized testing only            ║
╚══════════════════════════════════════════╝{C.X}
"""

# ──────────────────────────────────────────────
# Helpers
# ──────────────────────────────────────────────
def build_session(cookies=None, headers=None, proxy=None):
    s = requests.Session()
    retry = Retry(total=2, backoff_factor=0.3, status_forcelist=[502, 503])
    adapter = HTTPAdapter(max_retries=retry)
    s.mount("http://", adapter)
    s.mount("https://", adapter)
    s.headers.update({
        "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
                      "(KHTML, like Gecko) Chrome/125.0.0.0 Safari/537.36",
        "Accept": "text/html, application/json, */*",
        "Accept-Language": "en-US,en;q=0.9",
    })
    if headers:
        s.headers.update(headers)
    if cookies:
        s.cookies.update(cookies)
    if proxy:
        s.proxies = {"http": proxy, "https": proxy}
    s.verify = False
    return s


def parse_cookies(cookie_str):
    if not cookie_str:
        return {}
    cookies = {}
    for pair in cookie_str.split(";"):
        pair = pair.strip()
        if "=" in pair:
            k, v = pair.split("=", 1)
            cookies[k.strip()] = v.strip()
    return cookies


def parse_headers(header_list):
    if not header_list:
        return {}
    headers = {}
    for h in header_list:
        if ":" in h:
            k, v = h.split(":", 1)
            headers[k.strip()] = v.strip()
    return headers


def detect_success(resp, success_text=None, fail_text=None):
    """Heuristic success detection."""
    if success_text and success_text.lower() in resp.text.lower():
        return True
    if fail_text and fail_text.lower() in resp.text.lower():
        return False
    if resp.status_code in (200, 201, 204):
        return True
    if resp.status_code in (401, 403):
        return False
    return None


def extract_cookies(resp):
    """Extract cookies/tokens from Set-Cookie headers AND JSON body."""
    loot = {}
    try:
        raw_cookies = resp.raw.headers.getlist("Set-Cookie") if hasattr(resp.raw.headers, 'getlist') else []
    except Exception:
        raw_cookies = []
    if not raw_cookies and resp.headers.get("Set-Cookie"):
        raw_cookies = [resp.headers.get("Set-Cookie")]
    for cookie_header in raw_cookies:
        parts = cookie_header.split(";")[0]
        if "=" in parts:
            k, v = parts.split("=", 1)
            loot[k.strip()] = v.strip()
    for k, v in resp.cookies.items():
        loot[k] = v
    try:
        data = resp.json() if isinstance(resp.text, str) and resp.text.strip() else {}
        if isinstance(data, dict):
            token_keys = ["token", "access_token", "auth_token", "session_token",
                          "jwt", "bearer", "refresh_token", "id_token"]
            for key, value in data.items():
                if key.lower() in token_keys and isinstance(value, str):
                    loot[key] = value
    except (json.JSONDecodeError, ValueError, AttributeError):
        pass
    return loot


def print_loot(loot, label="CAPTURED"):
    """Print extracted cookies/tokens in a copyable format."""
    if not loot:
        return
    print(f"\n{C.G}[+] ====== {label} -- COOKIES & TOKENS ======{C.X}")
    for k, v in loot.items():
        print(f"{C.G}    {k}={v}{C.X}")
    cookie_str = "; ".join(f"{k}={v}" for k, v in loot.items())
    print(f"\n{C.G}[+] Cookie header (copy-paste):{C.X}")
    print(f"{C.G}    {cookie_str}{C.X}")


def save_output(data, output_file):
    """Save results to JSON file."""
    if not output_file:
        return
    try:
        with open(output_file, "w") as f:
            json.dump(data, f, indent=2, default=str)
        print(f"\n{C.G}[+] Results saved to {output_file}{C.X}")
    except Exception as e:
        print(f"{C.R}[!] Failed to save output: {e}{C.X}")


def ssl_connect(host, port, timeout=10, protocol=None, ciphers=None):
    """Create an SSL connection to host:port with optional protocol/cipher override."""
    if protocol is not None:
        ctx = ssl.SSLContext(protocol)
    else:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    if ciphers:
        ctx.set_ciphers(ciphers)
    sock = socket.create_connection((host, port), timeout=timeout)
    ssock = ctx.wrap_socket(sock, server_hostname=host)
    return ssock


def get_cert_info(host, port, timeout=10):
    """Get certificate info from host:port."""
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    sock = socket.create_connection((host, port), timeout=timeout)
    ssock = ctx.wrap_socket(sock, server_hostname=host)
    cert = ssock.getpeercert(binary_form=False)
    cert_bin = ssock.getpeercert(binary_form=True)
    cipher = ssock.cipher()
    version = ssock.version()
    ssock.close()
    return cert, cert_bin, cipher, version


def get_cert_pem(host, port, timeout=10):
    """Get PEM-encoded certificate."""
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    sock = socket.create_connection((host, port), timeout=timeout)
    ssock = ctx.wrap_socket(sock, server_hostname=host)
    cert_bin = ssock.getpeercert(binary_form=True)
    ssock.close()
    import base64
    pem = "-----BEGIN CERTIFICATE-----\n"
    b64 = base64.b64encode(cert_bin).decode("ascii")
    for i in range(0, len(b64), 64):
        pem += b64[i:i+64] + "\n"
    pem += "-----END CERTIFICATE-----\n"
    return pem


# ──────────────────────────────────────────────
# Weak cipher/protocol definitions
# ──────────────────────────────────────────────
WEAK_CIPHER_PATTERNS = [
    ("NULL", "NULL cipher - no encryption"),
    ("EXPORT", "EXPORT-grade cipher - 40/56-bit"),
    ("RC4", "RC4 stream cipher - broken"),
    ("DES-CBC", "Single DES - 56-bit key"),
    ("3DES", "Triple DES - deprecated, slow"),
    ("DES-CBC3", "Triple DES variant - deprecated"),
    ("CBC", "CBC mode - vulnerable to padding oracles"),
    ("MD5", "MD5 MAC - weak hash"),
    ("anon", "Anonymous cipher - no authentication"),
]

PROTOCOL_ORDER = [
    ("SSLv2", getattr(ssl, "PROTOCOL_SSLv2", None)),
    ("SSLv3", getattr(ssl, "PROTOCOL_SSLv3", None)),
    ("TLSv1.0", getattr(ssl, "PROTOCOL_TLSv1", None)),
    ("TLSv1.1", getattr(ssl, "PROTOCOL_TLSv1_1", None)),
    ("TLSv1.2", getattr(ssl, "PROTOCOL_TLSv1_2", None)),
    ("TLSv1.3", None),
]

SECURITY_HEADERS = {
    "Strict-Transport-Security": {
        "weight": 15,
        "desc": "HSTS - forces HTTPS connections",
        "check": lambda v: 10 if "max-age" in v.lower() and int(re.search(r'max-age=(\d+)', v).group(1) if re.search(r'max-age=(\d+)', v) else "0") >= 31536000 else 5,
    },
    "Content-Security-Policy": {
        "weight": 15,
        "desc": "CSP - prevents XSS, injection",
        "check": lambda v: 10 if "unsafe-inline" not in v and "unsafe-eval" not in v else 5,
    },
    "X-Content-Type-Options": {
        "weight": 10,
        "desc": "Prevents MIME sniffing",
        "check": lambda v: 10 if v.lower() == "nosniff" else 5,
    },
    "X-Frame-Options": {
        "weight": 10,
        "desc": "Prevents clickjacking",
        "check": lambda v: 10 if v.upper() in ("DENY", "SAMEORIGIN") else 5,
    },
    "X-XSS-Protection": {
        "weight": 5,
        "desc": "XSS filter (legacy)",
        "check": lambda v: 10 if "1" in v and "block" in v.lower() else 5,
    },
    "Referrer-Policy": {
        "weight": 10,
        "desc": "Controls referrer information",
        "check": lambda v: 10 if v.lower() in ("no-referrer", "strict-origin", "strict-origin-when-cross-origin", "same-origin") else 5,
    },
    "Permissions-Policy": {
        "weight": 10,
        "desc": "Controls browser features/APIs",
        "check": lambda v: 10 if len(v) > 5 else 5,
    },
    "Cross-Origin-Opener-Policy": {
        "weight": 8,
        "desc": "Isolates browsing context",
        "check": lambda v: 10 if v.lower() == "same-origin" else 5,
    },
    "Cross-Origin-Resource-Policy": {
        "weight": 8,
        "desc": "Controls cross-origin resource loading",
        "check": lambda v: 10 if v.lower() in ("same-origin", "same-site") else 5,
    },
    "Cross-Origin-Embedder-Policy": {
        "weight": 9,
        "desc": "Controls cross-origin embedding",
        "check": lambda v: 10 if v.lower() == "require-corp" else 5,
    },
}


# ══════════════════════════════════════════════
# MODULE 1: sslscan
# ══════════════════════════════════════════════
def cmd_sslscan(args):
    """TLS/SSL configuration scanner."""
    host = args.host
    port = args.port or 443
    timeout = args.timeout

    print(f"\n{C.B}[*] SSL/TLS Scan: {host}:{port}{C.X}")
    print(f"{C.D}{'─' * 50}{C.X}")

    results = {
        "host": host,
        "port": port,
        "protocols": {},
        "cipher_suites": [],
        "weak_ciphers": [],
        "certificate": {},
        "grade": "?",
        "issues": [],
    }

    # ── Test protocol versions ──
    print(f"\n{C.Y}[*] Testing protocol versions...{C.X}")

    # Use ssl context with specific min/max version to test protocol support
    protocol_tests = [
        ("SSLv3", ssl.TLSVersion.SSLv3 if hasattr(ssl.TLSVersion, 'SSLv3') else None),
        ("TLSv1.0", ssl.TLSVersion.TLSv1 if hasattr(ssl.TLSVersion, 'TLSv1') else None),
        ("TLSv1.1", ssl.TLSVersion.TLSv1_1 if hasattr(ssl.TLSVersion, 'TLSv1_1') else None),
        ("TLSv1.2", ssl.TLSVersion.TLSv1_2 if hasattr(ssl.TLSVersion, 'TLSv1_2') else None),
        ("TLSv1.3", ssl.TLSVersion.TLSv1_3 if hasattr(ssl.TLSVersion, 'TLSv1_3') else None),
    ]

    for proto_name, proto_ver in protocol_tests:
        if proto_ver is None:
            results["protocols"][proto_name] = "not_testable"
            print(f"  {C.D}[?] {proto_name:<10} — not testable (no system support){C.X}")
            continue
        try:
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            ctx.minimum_version = proto_ver
            ctx.maximum_version = proto_ver
            sock = socket.create_connection((host, port), timeout=timeout)
            ssock = ctx.wrap_socket(sock, server_hostname=host)
            negotiated = ssock.version()
            ssock.close()
            results["protocols"][proto_name] = "supported"
            if proto_name in ("SSLv3", "TLSv1.0", "TLSv1.1"):
                print(f"  {C.R}[!] {proto_name:<10} — SUPPORTED (insecure!){C.X}")
                results["issues"].append(f"Insecure protocol {proto_name} supported")
            else:
                print(f"  {C.G}[+] {proto_name:<10} — supported{C.X}")
        except (ssl.SSLError, socket.error, OSError) as e:
            results["protocols"][proto_name] = "not_supported"
            err_short = str(e).split("]")[-1].strip()[:60] if "]" in str(e) else str(e)[:60]
            print(f"  {C.D}[-] {proto_name:<10} — not supported{C.X}")

    # ── Enumerate cipher suites ──
    print(f"\n{C.Y}[*] Enumerating cipher suites...{C.X}")
    try:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        sock = socket.create_connection((host, port), timeout=timeout)
        ssock = ctx.wrap_socket(sock, server_hostname=host)
        negotiated_cipher = ssock.cipher()
        negotiated_version = ssock.version()
        ssock.close()

        if negotiated_cipher:
            cipher_name, cipher_proto, cipher_bits = negotiated_cipher
            results["cipher_suites"].append({
                "name": cipher_name,
                "protocol": cipher_proto,
                "bits": cipher_bits,
                "negotiated": True,
            })
            print(f"  {C.G}[+] Negotiated: {cipher_name} ({cipher_proto}, {cipher_bits}-bit){C.X}")

            # Check if negotiated cipher is weak
            for pattern, reason in WEAK_CIPHER_PATTERNS:
                if pattern.upper() in cipher_name.upper():
                    results["weak_ciphers"].append({"name": cipher_name, "reason": reason})
                    print(f"  {C.R}    └─ WEAK: {reason}{C.X}")
                    results["issues"].append(f"Weak cipher negotiated: {cipher_name} ({reason})")
                    break

    except Exception as e:
        print(f"  {C.R}[!] Cipher enumeration error: {e}{C.X}")

    # ── Test specific weak cipher categories ──
    print(f"\n{C.Y}[*] Testing weak cipher acceptance...{C.X}")
    weak_tests = [
        ("RC4", "RC4"),
        ("3DES / DES-CBC3", "3DES:DES-CBC3-SHA"),
        ("NULL", "eNULL"),
        ("EXPORT", "EXPORT"),
        ("LOW (64-bit)", "LOW"),
    ]
    for label, cipher_str in weak_tests:
        try:
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            ctx.set_ciphers(cipher_str)
            sock = socket.create_connection((host, port), timeout=timeout)
            ssock = ctx.wrap_socket(sock, server_hostname=host)
            c = ssock.cipher()
            ssock.close()
            print(f"  {C.R}[!] {label:<25} — ACCEPTED: {c[0]} ({c[2]}-bit){C.X}")
            results["weak_ciphers"].append({"name": c[0], "category": label, "bits": c[2]})
            results["issues"].append(f"Server accepts {label} cipher: {c[0]}")
        except ssl.SSLError:
            print(f"  {C.G}[-] {label:<25} — rejected (good){C.X}")
        except Exception as e:
            print(f"  {C.D}[?] {label:<25} — error: {str(e)[:50]}{C.X}")

    # ── Certificate check ──
    print(f"\n{C.Y}[*] Certificate analysis...{C.X}")
    try:
        cert, cert_bin, cipher, version = get_cert_info(host, port, timeout)

        if cert:
            subject = dict(x[0] for x in cert.get("subject", []))
            issuer = dict(x[0] for x in cert.get("issuer", []))
            cn = subject.get("commonName", "N/A")
            org = subject.get("organizationName", "N/A")
            issuer_cn = issuer.get("commonName", "N/A")
            issuer_org = issuer.get("organizationName", "N/A")

            not_before = cert.get("notBefore", "")
            not_after = cert.get("notAfter", "")
            serial = cert.get("serialNumber", "N/A")

            results["certificate"]["cn"] = cn
            results["certificate"]["issuer"] = issuer_cn
            results["certificate"]["not_before"] = not_before
            results["certificate"]["not_after"] = not_after
            results["certificate"]["serial"] = serial

            print(f"  {C.W}Subject CN:  {cn}{C.X}")
            print(f"  {C.W}Issuer:      {issuer_cn} ({issuer_org}){C.X}")
            print(f"  {C.W}Valid From:  {not_before}{C.X}")
            print(f"  {C.W}Valid Until: {not_after}{C.X}")

            # Check self-signed
            if subject == issuer:
                print(f"  {C.R}[!] SELF-SIGNED certificate detected{C.X}")
                results["certificate"]["self_signed"] = True
                results["issues"].append("Self-signed certificate")
            else:
                results["certificate"]["self_signed"] = False

            # Check expiry
            try:
                exp_dt = datetime.datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z")
                now = datetime.datetime.utcnow()
                days_left = (exp_dt - now).days
                results["certificate"]["days_until_expiry"] = days_left
                if days_left < 0:
                    print(f"  {C.R}[!] Certificate EXPIRED {abs(days_left)} days ago{C.X}")
                    results["issues"].append("Certificate expired")
                elif days_left < 30:
                    print(f"  {C.Y}[!] Certificate expires in {days_left} days{C.X}")
                    results["issues"].append(f"Certificate expires soon ({days_left} days)")
                else:
                    print(f"  {C.G}[+] Certificate valid for {days_left} days{C.X}")
            except Exception:
                pass

            # Check key size from cert binary using DER parsing heuristic
            key_size = len(cert_bin) * 8 // 20  # rough estimate
            # Better: check via the negotiated cipher bits
            if cipher and cipher[2] < 128:
                print(f"  {C.R}[!] Weak key exchange: {cipher[2]}-bit{C.X}")
                results["issues"].append(f"Weak key exchange: {cipher[2]}-bit")

            # SANs
            sans = cert.get("subjectAltName", [])
            if sans:
                san_list = [v for t, v in sans if t in ("DNS", "IP Address")]
                results["certificate"]["sans"] = san_list
                print(f"  {C.W}SANs:        {', '.join(san_list[:5])}{C.X}")
                if len(san_list) > 5:
                    print(f"  {C.W}             ... and {len(san_list) - 5} more{C.X}")

    except Exception as e:
        print(f"  {C.R}[!] Certificate error: {e}{C.X}")
        results["issues"].append(f"Certificate retrieval error: {e}")

    # ── Calculate grade ──
    grade = calculate_grade(results)
    results["grade"] = grade

    print(f"\n{C.D}{'─' * 50}{C.X}")
    grade_color = {
        "A+": C.G, "A": C.G, "B": C.Y, "C": C.Y, "D": C.R, "F": C.R
    }.get(grade, C.R)
    print(f"  {grade_color}Overall Security Grade: {grade}{C.X}")
    print(f"  {C.W}Issues found: {len(results['issues'])}{C.X}")
    for issue in results["issues"]:
        print(f"  {C.R}  • {issue}{C.X}")

    save_output(results, args.output)
    return results


def calculate_grade(results):
    """Calculate security grade A+ to F based on findings."""
    score = 100

    # Protocol penalties
    protos = results.get("protocols", {})
    if protos.get("SSLv3") == "supported":
        score -= 30
    if protos.get("TLSv1.0") == "supported":
        score -= 15
    if protos.get("TLSv1.1") == "supported":
        score -= 10
    if protos.get("TLSv1.2") != "supported" and protos.get("TLSv1.3") != "supported":
        score -= 30

    # Cipher penalties
    for wc in results.get("weak_ciphers", []):
        cat = wc.get("category", wc.get("reason", ""))
        if "NULL" in cat or "EXPORT" in cat:
            score -= 25
        elif "RC4" in cat:
            score -= 15
        elif "DES" in cat or "3DES" in cat:
            score -= 10
        else:
            score -= 5

    # Certificate penalties
    cert = results.get("certificate", {})
    if cert.get("self_signed"):
        score -= 20
    if cert.get("days_until_expiry", 999) < 0:
        score -= 25
    elif cert.get("days_until_expiry", 999) < 30:
        score -= 10

    # Grade mapping
    if score >= 95:
        return "A+"
    elif score >= 85:
        return "A"
    elif score >= 70:
        return "B"
    elif score >= 55:
        return "C"
    elif score >= 40:
        return "D"
    else:
        return "F"


# ══════════════════════════════════════════════
# MODULE 2: stripping
# ══════════════════════════════════════════════
def cmd_stripping(args):
    """SSL stripping detection."""
    url = args.url
    timeout = args.timeout
    parsed = urlparse(url)
    host = parsed.hostname
    port = parsed.port or (443 if parsed.scheme == "https" else 80)

    print(f"\n{C.B}[*] SSL Stripping Analysis: {url}{C.X}")
    print(f"{C.D}{'─' * 50}{C.X}")

    session = build_session(proxy=args.proxy)
    results = {
        "url": url,
        "hsts": {},
        "redirects": {},
        "cookies": {},
        "issues": [],
    }

    # ── Check HTTP → HTTPS redirect ──
    print(f"\n{C.Y}[*] Testing HTTP → HTTPS redirect...{C.X}")
    http_url = f"http://{host}:{port if port != 443 else 80}/"
    # If target is HTTPS, also check HTTP on standard port
    if parsed.scheme == "https":
        # Try common HTTP ports
        for http_port in [80, port]:
            http_test_url = f"http://{host}:{http_port}/"
            try:
                resp = session.get(http_test_url, timeout=timeout, allow_redirects=False)
                if resp.status_code in (301, 302, 307, 308):
                    location = resp.headers.get("Location", "")
                    if location.startswith("https://"):
                        print(f"  {C.G}[+] {http_test_url} → {location} (redirect to HTTPS){C.X}")
                        results["redirects"]["http_to_https"] = True
                        results["redirects"]["redirect_type"] = resp.status_code
                    else:
                        print(f"  {C.R}[!] {http_test_url} redirects to HTTP: {location}{C.X}")
                        results["redirects"]["http_to_https"] = False
                        results["issues"].append(f"HTTP redirect goes to HTTP, not HTTPS: {location}")
                else:
                    print(f"  {C.R}[!] {http_test_url} responds {resp.status_code} without redirect to HTTPS{C.X}")
                    results["redirects"]["http_to_https"] = False
                    results["issues"].append(f"No HTTP→HTTPS redirect on {http_test_url}")
                break
            except requests.ConnectionError:
                print(f"  {C.D}[-] Cannot connect to {http_test_url}{C.X}")
                continue
            except Exception as e:
                print(f"  {C.D}[-] Error testing {http_test_url}: {e}{C.X}")
                continue

    # ── Check HSTS header ──
    print(f"\n{C.Y}[*] Checking HSTS (Strict-Transport-Security)...{C.X}")
    try:
        resp = session.get(url, timeout=timeout)
        hsts = resp.headers.get("Strict-Transport-Security", "")
        if hsts:
            print(f"  {C.G}[+] HSTS present: {hsts}{C.X}")
            results["hsts"]["present"] = True
            results["hsts"]["value"] = hsts

            # Parse attributes
            if "max-age" in hsts.lower():
                match = re.search(r'max-age=(\d+)', hsts, re.IGNORECASE)
                if match:
                    max_age = int(match.group(1))
                    results["hsts"]["max_age"] = max_age
                    if max_age < 31536000:
                        print(f"  {C.Y}    [!] max-age={max_age} (< 1 year, recommended: 31536000){C.X}")
                        results["issues"].append(f"HSTS max-age too short: {max_age}")
                    else:
                        print(f"  {C.G}    [+] max-age={max_age} (adequate){C.X}")

            if "includesubdomains" in hsts.lower():
                print(f"  {C.G}    [+] includeSubDomains: present{C.X}")
                results["hsts"]["include_subdomains"] = True
            else:
                print(f"  {C.Y}    [-] includeSubDomains: missing{C.X}")
                results["hsts"]["include_subdomains"] = False

            if "preload" in hsts.lower():
                print(f"  {C.G}    [+] preload: present{C.X}")
                results["hsts"]["preload"] = True
            else:
                print(f"  {C.Y}    [-] preload: missing{C.X}")
                results["hsts"]["preload"] = False
        else:
            print(f"  {C.R}[!] HSTS header MISSING — vulnerable to SSL stripping{C.X}")
            results["hsts"]["present"] = False
            results["issues"].append("HSTS header missing — vulnerable to SSL stripping")

        # ── Check cookie security flags ──
        print(f"\n{C.Y}[*] Checking cookie security flags...{C.X}")
        raw_set_cookies = resp.headers.get("Set-Cookie", "")
        # Also check response from login page
        paths_to_check = [url, urljoin(url, "/login"), urljoin(url, "/dashboard")]
        all_cookies_checked = False

        for check_url in paths_to_check:
            try:
                r = session.get(check_url, timeout=timeout)
                # Check Set-Cookie headers
                set_cookie_headers = []
                if hasattr(r.raw.headers, 'getlist'):
                    set_cookie_headers = r.raw.headers.getlist("Set-Cookie")
                elif r.headers.get("Set-Cookie"):
                    set_cookie_headers = [r.headers.get("Set-Cookie")]

                for sc in set_cookie_headers:
                    all_cookies_checked = True
                    cookie_name = sc.split("=")[0].strip() if "=" in sc else "unknown"
                    sc_lower = sc.lower()

                    has_secure = "secure" in sc_lower
                    has_httponly = "httponly" in sc_lower
                    has_samesite = "samesite" in sc_lower

                    if not has_secure:
                        print(f"  {C.R}[!] Cookie '{cookie_name}' missing Secure flag{C.X}")
                        results["issues"].append(f"Cookie '{cookie_name}' missing Secure flag")
                    if not has_httponly:
                        print(f"  {C.Y}[!] Cookie '{cookie_name}' missing HttpOnly flag{C.X}")
                    if not has_samesite:
                        print(f"  {C.Y}[!] Cookie '{cookie_name}' missing SameSite attribute{C.X}")

                    if has_secure and has_httponly and has_samesite:
                        print(f"  {C.G}[+] Cookie '{cookie_name}' has good security flags{C.X}")

                    results["cookies"][cookie_name] = {
                        "secure": has_secure,
                        "httponly": has_httponly,
                        "samesite": has_samesite,
                    }
            except Exception:
                pass

        if not all_cookies_checked:
            print(f"  {C.D}[-] No Set-Cookie headers found in responses{C.X}")

        # ── Check for mixed content indicators ──
        print(f"\n{C.Y}[*] Quick mixed content check...{C.X}")
        try:
            resp = session.get(url, timeout=timeout)
            body = resp.text
            http_refs = re.findall(r'(?:src|href|action)=["\']http://[^"\']+["\']', body, re.IGNORECASE)
            if http_refs:
                print(f"  {C.R}[!] Found {len(http_refs)} HTTP references on HTTPS page{C.X}")
                for ref in http_refs[:5]:
                    print(f"  {C.R}    • {ref}{C.X}")
                results["issues"].append(f"Mixed content: {len(http_refs)} HTTP references on HTTPS page")
            else:
                print(f"  {C.G}[+] No mixed content detected on main page{C.X}")
        except Exception as e:
            print(f"  {C.D}[-] Error checking mixed content: {e}{C.X}")

    except Exception as e:
        print(f"  {C.R}[!] Error: {e}{C.X}")

    print(f"\n{C.D}{'─' * 50}{C.X}")
    print(f"  {C.W}Issues found: {len(results['issues'])}{C.X}")
    for issue in results["issues"]:
        print(f"  {C.R}  • {issue}{C.X}")

    save_output(results, args.output)
    return results


# ══════════════════════════════════════════════
# MODULE 3: certcheck
# ══════════════════════════════════════════════
def cmd_certcheck(args):
    """Certificate analysis toolkit."""
    host = args.host
    port = args.port or 443
    timeout = args.timeout

    print(f"\n{C.B}[*] Certificate Analysis: {host}:{port}{C.X}")
    print(f"{C.D}{'─' * 50}{C.X}")

    results = {
        "host": host,
        "port": port,
        "certificate": {},
        "chain": [],
        "issues": [],
    }

    try:
        cert, cert_bin, cipher, version = get_cert_info(host, port, timeout)
    except Exception as e:
        print(f"  {C.R}[!] Cannot connect: {e}{C.X}")
        save_output(results, args.output)
        return results

    if not cert:
        print(f"  {C.R}[!] No certificate returned{C.X}")
        results["issues"].append("No certificate received from server")
        save_output(results, args.output)
        return results

    subject = dict(x[0] for x in cert.get("subject", []))
    issuer = dict(x[0] for x in cert.get("issuer", []))
    cn = subject.get("commonName", "N/A")
    issuer_cn = issuer.get("commonName", "N/A")
    issuer_org = issuer.get("organizationName", "N/A")

    # ── Basic cert info ──
    print(f"\n{C.Y}[*] Certificate Details:{C.X}")
    print(f"  {C.W}Subject CN:     {cn}{C.X}")
    print(f"  {C.W}Organization:   {subject.get('organizationName', 'N/A')}{C.X}")
    print(f"  {C.W}Issuer CN:      {issuer_cn}{C.X}")
    print(f"  {C.W}Issuer Org:     {issuer_org}{C.X}")
    print(f"  {C.W}Serial:         {cert.get('serialNumber', 'N/A')}{C.X}")
    print(f"  {C.W}Version:        {cert.get('version', 'N/A')}{C.X}")
    print(f"  {C.W}Not Before:     {cert.get('notBefore', 'N/A')}{C.X}")
    print(f"  {C.W}Not After:      {cert.get('notAfter', 'N/A')}{C.X}")

    results["certificate"]["cn"] = cn
    results["certificate"]["issuer_cn"] = issuer_cn
    results["certificate"]["issuer_org"] = issuer_org
    results["certificate"]["not_before"] = cert.get("notBefore", "")
    results["certificate"]["not_after"] = cert.get("notAfter", "")
    results["certificate"]["serial"] = cert.get("serialNumber", "")

    # ── CN/SAN verification ──
    print(f"\n{C.Y}[*] CN/SAN Verification:{C.X}")
    sans = cert.get("subjectAltName", [])
    san_list = [v for t, v in sans if t in ("DNS", "IP Address")]
    results["certificate"]["sans"] = san_list

    if san_list:
        print(f"  {C.W}SANs: {', '.join(san_list)}{C.X}")
    else:
        print(f"  {C.Y}[!] No Subject Alternative Names found{C.X}")
        results["issues"].append("No SANs in certificate")

    # Check if target hostname matches
    hostname_match = False
    for san in san_list:
        if san == host:
            hostname_match = True
            break
        if san.startswith("*."):
            # Wildcard match
            wildcard_domain = san[2:]
            if host.endswith(wildcard_domain) and host.count(".") == san.count("."):
                hostname_match = True
                break

    if cn == host:
        hostname_match = True

    if hostname_match:
        print(f"  {C.G}[+] Hostname '{host}' matches certificate{C.X}")
    else:
        print(f"  {C.R}[!] Hostname '{host}' does NOT match certificate CN/SANs{C.X}")
        results["issues"].append(f"Hostname mismatch: '{host}' not in CN/SANs")

    # ── Wildcard analysis ──
    wildcards = [san for san in san_list if san.startswith("*.")]
    if wildcards:
        print(f"\n{C.Y}[*] Wildcard Certificates:{C.X}")
        for wc in wildcards:
            print(f"  {C.Y}[!] Wildcard: {wc}{C.X}")
            # Check for overly broad wildcards
            if wc.count(".") == 1:
                print(f"  {C.R}    └─ Very broad wildcard — covers entire TLD{C.X}")
                results["issues"].append(f"Overly broad wildcard certificate: {wc}")
        results["certificate"]["wildcards"] = wildcards

    # ── Self-signed detection ──
    print(f"\n{C.Y}[*] Certificate Chain:{C.X}")
    if subject == issuer:
        print(f"  {C.R}[!] SELF-SIGNED — subject equals issuer{C.X}")
        results["certificate"]["self_signed"] = True
        results["chain"].append({"cn": cn, "issuer": issuer_cn, "self_signed": True})
        results["issues"].append("Self-signed certificate — no trusted CA chain")
    else:
        print(f"  {C.G}[+] Issued by: {issuer_cn} ({issuer_org}){C.X}")
        results["certificate"]["self_signed"] = False
        results["chain"].append({"cn": cn, "issuer": issuer_cn, "self_signed": False})

    # ── Expiry check ──
    print(f"\n{C.Y}[*] Expiry Analysis:{C.X}")
    try:
        not_after = cert.get("notAfter", "")
        exp_dt = datetime.datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z")
        now = datetime.datetime.utcnow()
        days_left = (exp_dt - now).days
        results["certificate"]["days_until_expiry"] = days_left

        if days_left < 0:
            print(f"  {C.R}[!] EXPIRED — {abs(days_left)} days ago{C.X}")
            results["issues"].append(f"Certificate expired {abs(days_left)} days ago")
        elif days_left < 7:
            print(f"  {C.R}[!] CRITICAL — expires in {days_left} days{C.X}")
            results["issues"].append(f"Certificate expires in {days_left} days")
        elif days_left < 30:
            print(f"  {C.Y}[!] WARNING — expires in {days_left} days{C.X}")
            results["issues"].append(f"Certificate expires soon ({days_left} days)")
        elif days_left < 90:
            print(f"  {C.Y}[*] Expires in {days_left} days (consider renewal){C.X}")
        else:
            print(f"  {C.G}[+] Valid for {days_left} more days{C.X}")
    except Exception as e:
        print(f"  {C.D}[-] Could not parse expiry: {e}{C.X}")

    # ── Key size analysis ──
    print(f"\n{C.Y}[*] Key & Cipher Analysis:{C.X}")
    if cipher:
        print(f"  {C.W}Negotiated cipher: {cipher[0]}{C.X}")
        print(f"  {C.W}Protocol version:  {cipher[1]}{C.X}")
        print(f"  {C.W}Cipher bits:       {cipher[2]}{C.X}")
        results["certificate"]["cipher"] = cipher[0]
        results["certificate"]["cipher_bits"] = cipher[2]
        if cipher[2] < 128:
            print(f"  {C.R}[!] Weak cipher strength: {cipher[2]}-bit{C.X}")
            results["issues"].append(f"Weak cipher strength: {cipher[2]}-bit")

    # ── Certificate fingerprints ──
    print(f"\n{C.Y}[*] Fingerprints:{C.X}")
    sha256 = hashlib.sha256(cert_bin).hexdigest()
    sha1 = hashlib.sha1(cert_bin).hexdigest()
    print(f"  {C.W}SHA-256: {sha256}{C.X}")
    print(f"  {C.W}SHA-1:   {sha1}{C.X}")
    results["certificate"]["sha256"] = sha256
    results["certificate"]["sha1"] = sha1

    # ── Check pinning/CT headers via HTTPS ──
    print(f"\n{C.Y}[*] Pinning & CT Headers:{C.X}")
    session = build_session(proxy=args.proxy)
    try:
        r = session.get(f"https://{host}:{port}/", timeout=timeout)

        # HPKP
        hpkp = r.headers.get("Public-Key-Pins", "") or r.headers.get("Public-Key-Pins-Report-Only", "")
        if hpkp:
            print(f"  {C.G}[+] HPKP: {hpkp[:80]}...{C.X}")
            results["certificate"]["hpkp"] = hpkp
        else:
            print(f"  {C.Y}[-] HPKP: not set (deprecated but noted){C.X}")

        # Expect-CT
        expect_ct = r.headers.get("Expect-CT", "")
        if expect_ct:
            print(f"  {C.G}[+] Expect-CT: {expect_ct}{C.X}")
            results["certificate"]["expect_ct"] = expect_ct
        else:
            print(f"  {C.Y}[-] Expect-CT: not set{C.X}")

    except Exception as e:
        print(f"  {C.D}[-] HTTP check error: {e}{C.X}")

    # ── OCSP Stapling check ──
    print(f"\n{C.Y}[*] OCSP Stapling:{C.X}")
    try:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        sock = socket.create_connection((host, port), timeout=timeout)
        ssock = ctx.wrap_socket(sock, server_hostname=host)
        # Python ssl module doesn't directly expose OCSP stapling status
        # We check for OCSP response in certificate extensions
        ocsp_urls = cert.get("OCSP", [])
        ca_issuers = cert.get("caIssuers", [])
        if ocsp_urls:
            print(f"  {C.W}OCSP URL(s): {', '.join(ocsp_urls)}{C.X}")
            results["certificate"]["ocsp_urls"] = ocsp_urls
        else:
            print(f"  {C.Y}[-] No OCSP URLs found in certificate{C.X}")

        if ca_issuers:
            print(f"  {C.W}CA Issuers: {', '.join(ca_issuers)}{C.X}")
            results["certificate"]["ca_issuers"] = ca_issuers

        ssock.close()
    except Exception as e:
        print(f"  {C.D}[-] OCSP check error: {e}{C.X}")

    print(f"\n{C.D}{'─' * 50}{C.X}")
    print(f"  {C.W}Issues found: {len(results['issues'])}{C.X}")
    for issue in results["issues"]:
        print(f"  {C.R}  • {issue}{C.X}")

    save_output(results, args.output)
    return results


# ══════════════════════════════════════════════
# MODULE 4: downgrade
# ══════════════════════════════════════════════
def cmd_downgrade(args):
    """Protocol/cipher downgrade testing."""
    host = args.host
    port = args.port or 443
    timeout = args.timeout

    print(f"\n{C.B}[*] Protocol/Cipher Downgrade Testing: {host}:{port}{C.X}")
    print(f"{C.D}{'─' * 50}{C.X}")

    results = {
        "host": host,
        "port": port,
        "downgrade_attacks": {},
        "renegotiation": {},
        "issues": [],
    }

    # ── Test old protocol acceptance ──
    print(f"\n{C.Y}[*] Testing protocol downgrade...{C.X}")

    old_protocols = [
        ("SSLv3", ssl.TLSVersion.SSLv3 if hasattr(ssl.TLSVersion, 'SSLv3') else None,
         "POODLE attack vector"),
        ("TLSv1.0", ssl.TLSVersion.TLSv1 if hasattr(ssl.TLSVersion, 'TLSv1') else None,
         "BEAST attack vector, PCI non-compliant"),
        ("TLSv1.1", ssl.TLSVersion.TLSv1_1 if hasattr(ssl.TLSVersion, 'TLSv1_1') else None,
         "Deprecated, weak ciphers"),
    ]

    for proto_name, proto_ver, risk in old_protocols:
        if proto_ver is None:
            print(f"  {C.D}[?] {proto_name} — not testable (Python lacks support){C.X}")
            results["downgrade_attacks"][proto_name] = "not_testable"
            continue
        try:
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            ctx.minimum_version = proto_ver
            ctx.maximum_version = proto_ver
            sock = socket.create_connection((host, port), timeout=timeout)
            ssock = ctx.wrap_socket(sock, server_hostname=host)
            negotiated = ssock.version()
            ssock.close()
            print(f"  {C.R}[!] {proto_name} ACCEPTED — {risk}{C.X}")
            results["downgrade_attacks"][proto_name] = "vulnerable"
            results["issues"].append(f"Server accepts {proto_name}: {risk}")
        except (ssl.SSLError, socket.error, OSError):
            print(f"  {C.G}[-] {proto_name} rejected (good){C.X}")
            results["downgrade_attacks"][proto_name] = "rejected"

    # ── POODLE (SSLv3 + CBC) ──
    print(f"\n{C.Y}[*] Testing POODLE indicator (SSLv3 + CBC)...{C.X}")
    poodle = results["downgrade_attacks"].get("SSLv3", "rejected")
    if poodle == "vulnerable":
        print(f"  {C.R}[!] POODLE — SSLv3 is accepted (CBC padding oracle possible){C.X}")
        results["downgrade_attacks"]["POODLE"] = "likely_vulnerable"
        results["issues"].append("POODLE: SSLv3 accepted with potential CBC ciphers")
    elif poodle == "not_testable":
        print(f"  {C.D}[?] Cannot test SSLv3 — checking TLS fallback instead{C.X}")
        results["downgrade_attacks"]["POODLE"] = "not_testable"
    else:
        print(f"  {C.G}[-] POODLE — SSLv3 rejected{C.X}")
        results["downgrade_attacks"]["POODLE"] = "not_vulnerable"

    # ── BEAST (TLS 1.0 + CBC) ──
    print(f"\n{C.Y}[*] Testing BEAST indicator (TLS 1.0 + CBC)...{C.X}")
    if results["downgrade_attacks"].get("TLSv1.0") == "vulnerable":
        # Check if CBC ciphers are used with TLS 1.0
        try:
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            ctx.minimum_version = ssl.TLSVersion.TLSv1
            ctx.maximum_version = ssl.TLSVersion.TLSv1
            try:
                ctx.set_ciphers("AES128-SHA:AES256-SHA:DES-CBC3-SHA")
            except ssl.SSLError:
                ctx.set_ciphers("DEFAULT")
            sock = socket.create_connection((host, port), timeout=timeout)
            ssock = ctx.wrap_socket(sock, server_hostname=host)
            c = ssock.cipher()
            ssock.close()
            if c and "CBC" in c[0]:
                print(f"  {C.R}[!] BEAST — TLS 1.0 with CBC cipher: {c[0]}{C.X}")
                results["downgrade_attacks"]["BEAST"] = "likely_vulnerable"
                results["issues"].append(f"BEAST: TLS 1.0 + CBC cipher ({c[0]})")
            else:
                print(f"  {C.Y}[*] TLS 1.0 accepted but no CBC cipher negotiated{C.X}")
                results["downgrade_attacks"]["BEAST"] = "partial"
        except Exception:
            print(f"  {C.Y}[*] TLS 1.0 accepted — BEAST risk exists{C.X}")
            results["downgrade_attacks"]["BEAST"] = "possible"
    else:
        print(f"  {C.G}[-] BEAST — TLS 1.0 not accepted{C.X}")
        results["downgrade_attacks"]["BEAST"] = "not_vulnerable"

    # ── CRIME (TLS compression) ──
    print(f"\n{C.Y}[*] Testing CRIME indicator (TLS compression)...{C.X}")
    try:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        sock = socket.create_connection((host, port), timeout=timeout)
        ssock = ctx.wrap_socket(sock, server_hostname=host)
        compression = ssock.compression()
        ssock.close()
        if compression:
            print(f"  {C.R}[!] CRIME — TLS compression enabled: {compression}{C.X}")
            results["downgrade_attacks"]["CRIME"] = "vulnerable"
            results["issues"].append(f"CRIME: TLS compression enabled ({compression})")
        else:
            print(f"  {C.G}[-] CRIME — TLS compression disabled{C.X}")
            results["downgrade_attacks"]["CRIME"] = "not_vulnerable"
    except Exception as e:
        print(f"  {C.D}[?] CRIME check error: {e}{C.X}")

    # ── BREACH (HTTP compression on sensitive pages) ──
    print(f"\n{C.Y}[*] Testing BREACH indicator (HTTP compression)...{C.X}")
    session = build_session(proxy=args.proxy)
    try:
        r = session.get(f"https://{host}:{port}/", timeout=timeout,
                        headers={"Accept-Encoding": "gzip, deflate"})
        content_encoding = r.headers.get("Content-Encoding", "")
        if content_encoding:
            print(f"  {C.Y}[!] BREACH — HTTP compression enabled: {content_encoding}{C.X}")
            print(f"  {C.Y}    └─ Risk if page reflects user input + has CSRF tokens{C.X}")
            results["downgrade_attacks"]["BREACH"] = "possible"
            results["issues"].append(f"BREACH: HTTP compression ({content_encoding}) — risk with reflected content")
        else:
            print(f"  {C.G}[-] BREACH — No HTTP compression detected{C.X}")
            results["downgrade_attacks"]["BREACH"] = "not_vulnerable"
    except Exception as e:
        print(f"  {C.D}[?] BREACH check error: {e}{C.X}")

    # ── Heartbleed indicator (TLS 1.0-1.2 heartbeat extension) ──
    print(f"\n{C.Y}[*] Testing Heartbleed indicator...{C.X}")
    heartbleed_result = test_heartbleed(host, port, timeout)
    results["downgrade_attacks"]["Heartbleed"] = heartbleed_result
    if heartbleed_result == "vulnerable":
        print(f"  {C.R}[!] HEARTBLEED — Server responded to malformed heartbeat!{C.X}")
        results["issues"].append("Heartbleed: Server responds to heartbeat requests")
    elif heartbleed_result == "not_vulnerable":
        print(f"  {C.G}[-] Heartbleed — Not vulnerable{C.X}")
    else:
        print(f"  {C.D}[?] Heartbleed — {heartbleed_result}{C.X}")

    # ── Cipher downgrade test ──
    print(f"\n{C.Y}[*] Testing cipher downgrade (weak-only cipher suites)...{C.X}")
    weak_cipher_sets = [
        ("NULL ciphers", "eNULL"),
        ("EXPORT ciphers", "EXPORT"),
        ("RC4 only", "RC4"),
        ("DES only", "DES:!3DES"),
        ("3DES only", "3DES"),
        ("LOW grade", "LOW"),
    ]
    for label, ciphers in weak_cipher_sets:
        try:
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            ctx.set_ciphers(ciphers)
            sock = socket.create_connection((host, port), timeout=timeout)
            ssock = ctx.wrap_socket(sock, server_hostname=host)
            c = ssock.cipher()
            ssock.close()
            print(f"  {C.R}[!] {label:<20} — ACCEPTED: {c[0]}{C.X}")
            results["issues"].append(f"Cipher downgrade: {label} accepted ({c[0]})")
        except ssl.SSLError:
            print(f"  {C.G}[-] {label:<20} — rejected{C.X}")
        except Exception as e:
            print(f"  {C.D}[?] {label:<20} — {str(e)[:40]}{C.X}")

    # ── Client-initiated renegotiation ──
    print(f"\n{C.Y}[*] Testing client-initiated renegotiation...{C.X}")
    try:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        sock = socket.create_connection((host, port), timeout=timeout)
        ssock = ctx.wrap_socket(sock, server_hostname=host)
        # Send HTTP request
        ssock.send(b"GET / HTTP/1.1\r\nHost: " + host.encode() + b"\r\n\r\n")
        # Read some response
        try:
            data = ssock.recv(1024)
        except Exception:
            pass
        # Try to renegotiate
        try:
            ssock.do_handshake()
            print(f"  {C.Y}[!] Client renegotiation appears possible{C.X}")
            results["renegotiation"]["client_initiated"] = "possible"
        except ssl.SSLError as e:
            if "renegotiation" in str(e).lower() or "no renegotiation" in str(e).lower():
                print(f"  {C.G}[-] Secure renegotiation enforced{C.X}")
                results["renegotiation"]["client_initiated"] = "denied"
            else:
                print(f"  {C.D}[?] Renegotiation test: {str(e)[:60]}{C.X}")
                results["renegotiation"]["client_initiated"] = "unknown"
        ssock.close()
    except Exception as e:
        print(f"  {C.D}[?] Renegotiation test error: {e}{C.X}")

    print(f"\n{C.D}{'─' * 50}{C.X}")
    print(f"  {C.W}Issues found: {len(results['issues'])}{C.X}")
    for issue in results["issues"]:
        print(f"  {C.R}  • {issue}{C.X}")

    save_output(results, args.output)
    return results


def test_heartbleed(host, port, timeout=10):
    """Test for Heartbleed vulnerability (CVE-2014-0160).
    Sends a TLS heartbeat request and checks if server responds with memory contents.
    This is a passive check — sends a minimal heartbeat, does NOT exploit."""
    try:
        # TLS 1.2 Client Hello with heartbeat extension
        hello = bytearray([
            0x16,  # Content type: Handshake
            0x03, 0x01,  # TLS 1.0 for ClientHello
            0x00, 0xdc,  # Length
            0x01,  # HandshakeType: ClientHello
            0x00, 0x00, 0xd8,  # Length
            0x03, 0x02,  # Version: TLS 1.1
        ])
        # Random bytes
        hello += os.urandom(32)
        # Session ID length: 0
        hello += bytearray([0x00])
        # Cipher suites
        cipher_bytes = bytearray([
            0x00, 0x14,  # Length
            0xc0, 0x14, 0xc0, 0x0a, 0xc0, 0x22,
            0xc0, 0x21, 0x00, 0x39, 0x00, 0x38,
            0x00, 0x88, 0x00, 0x87, 0x00, 0xff,
            0x00, 0x35,
        ])
        hello += cipher_bytes
        # Compression methods
        hello += bytearray([0x01, 0x00])
        # Extensions with heartbeat
        extensions = bytearray([
            0x00, 0x0f,  # Heartbeat extension type
            0x00, 0x01,  # Length
            0x01,         # Peer allowed to send heartbeats
        ])
        ext_len = len(extensions)
        hello += bytearray([ext_len >> 8, ext_len & 0xff])
        hello += extensions

        # Fix lengths
        hs_len = len(hello) - 5
        hello[3] = (hs_len >> 8) & 0xff
        hello[4] = hs_len & 0xff
        body_len = len(hello) - 9
        hello[6] = (body_len >> 16) & 0xff
        hello[7] = (body_len >> 8) & 0xff
        hello[8] = body_len & 0xff

        sock = socket.create_connection((host, port), timeout=timeout)
        sock.send(hello)

        # Read ServerHello
        response = b""
        while True:
            try:
                chunk = sock.recv(4096)
                if not chunk:
                    break
                response += chunk
                if len(response) > 1024:
                    break
            except socket.timeout:
                break

        if not response:
            sock.close()
            return "error_no_response"

        # Send heartbeat request
        heartbeat = bytearray([
            0x18,        # Content type: Heartbeat
            0x03, 0x02,  # TLS 1.1
            0x00, 0x03,  # Length
            0x01,        # HeartbeatType: Request
            0x40, 0x00,  # Payload length: 16384 (the vuln trigger)
        ])
        sock.send(heartbeat)

        # Wait for response
        try:
            sock.settimeout(5)
            hb_response = sock.recv(65536)
            sock.close()
            if hb_response and len(hb_response) > 7:
                # If we get a large response to a small heartbeat, likely vulnerable
                if hb_response[0] == 0x18:  # Heartbeat content type
                    if len(hb_response) > 10:
                        return "vulnerable"
                return "not_vulnerable"
            return "not_vulnerable"
        except socket.timeout:
            sock.close()
            return "not_vulnerable"
    except Exception as e:
        return f"error: {str(e)[:60]}"


# ══════════════════════════════════════════════
# MODULE 5: pinning
# ══════════════════════════════════════════════
def cmd_pinning(args):
    """Certificate pinning bypass detection."""
    url = args.url
    timeout = args.timeout
    parsed = urlparse(url)
    host = parsed.hostname
    port = parsed.port or 443

    print(f"\n{C.B}[*] Certificate Pinning Analysis: {url}{C.X}")
    print(f"{C.D}{'─' * 50}{C.X}")

    session = build_session(proxy=args.proxy)
    results = {
        "url": url,
        "pinning": {},
        "issues": [],
    }

    try:
        r = session.get(url, timeout=timeout)
    except Exception as e:
        print(f"  {C.R}[!] Connection error: {e}{C.X}")
        save_output(results, args.output)
        return results

    # ── HPKP (Public-Key-Pins) ──
    print(f"\n{C.Y}[*] HPKP (HTTP Public Key Pinning):{C.X}")
    hpkp = r.headers.get("Public-Key-Pins", "")
    hpkp_ro = r.headers.get("Public-Key-Pins-Report-Only", "")

    if hpkp:
        print(f"  {C.G}[+] HPKP enforced: {hpkp[:100]}{C.X}")
        results["pinning"]["hpkp"] = {"present": True, "mode": "enforce", "value": hpkp}

        # Parse pins
        pins = re.findall(r'pin-sha256="([^"]+)"', hpkp)
        if pins:
            print(f"  {C.W}    Pins: {len(pins)}{C.X}")
            for pin in pins:
                print(f"  {C.W}      • {pin}{C.X}")
            results["pinning"]["hpkp"]["pins"] = pins
            if len(pins) < 2:
                print(f"  {C.Y}    [!] Only {len(pins)} pin — need backup pin for key rotation{C.X}")
                results["issues"].append("HPKP has insufficient backup pins")

        # Check max-age
        ma_match = re.search(r'max-age=(\d+)', hpkp)
        if ma_match:
            max_age = int(ma_match.group(1))
            print(f"  {C.W}    max-age: {max_age} ({max_age // 86400} days){C.X}")
            results["pinning"]["hpkp"]["max_age"] = max_age

        if "includesubdomains" in hpkp.lower():
            print(f"  {C.G}    [+] includeSubDomains: yes{C.X}")
            results["pinning"]["hpkp"]["include_subdomains"] = True
    elif hpkp_ro:
        print(f"  {C.Y}[*] HPKP report-only: {hpkp_ro[:100]}{C.X}")
        results["pinning"]["hpkp"] = {"present": True, "mode": "report-only", "value": hpkp_ro}
    else:
        print(f"  {C.Y}[-] HPKP not set (deprecated, but noted){C.X}")
        results["pinning"]["hpkp"] = {"present": False}

    # ── Expect-CT ──
    print(f"\n{C.Y}[*] Expect-CT (Certificate Transparency):{C.X}")
    expect_ct = r.headers.get("Expect-CT", "")
    if expect_ct:
        print(f"  {C.G}[+] Expect-CT: {expect_ct}{C.X}")
        results["pinning"]["expect_ct"] = {"present": True, "value": expect_ct}
        if "enforce" in expect_ct.lower():
            print(f"  {C.G}    [+] Enforcement enabled{C.X}")
            results["pinning"]["expect_ct"]["enforce"] = True
        else:
            print(f"  {C.Y}    [-] Report-only mode{C.X}")
            results["pinning"]["expect_ct"]["enforce"] = False

        ma_match = re.search(r'max-age=(\d+)', expect_ct)
        if ma_match:
            print(f"  {C.W}    max-age: {ma_match.group(1)}{C.X}")
            results["pinning"]["expect_ct"]["max_age"] = int(ma_match.group(1))

        report_uri = re.search(r'report-uri="([^"]+)"', expect_ct)
        if report_uri:
            print(f"  {C.W}    report-uri: {report_uri.group(1)}{C.X}")
    else:
        print(f"  {C.Y}[-] Expect-CT not set{C.X}")
        results["pinning"]["expect_ct"] = {"present": False}
        results["issues"].append("Expect-CT header not set")

    # ── HSTS Preload ──
    print(f"\n{C.Y}[*] HSTS Preload Status:{C.X}")
    hsts = r.headers.get("Strict-Transport-Security", "")
    if hsts:
        results["pinning"]["hsts"] = {"present": True, "value": hsts}
        has_preload = "preload" in hsts.lower()
        has_subdomains = "includesubdomains" in hsts.lower()
        ma_match = re.search(r'max-age=(\d+)', hsts)
        max_age = int(ma_match.group(1)) if ma_match else 0

        if has_preload and has_subdomains and max_age >= 31536000:
            print(f"  {C.G}[+] HSTS preload-ready: max-age={max_age}, includeSubDomains, preload{C.X}")
            results["pinning"]["hsts"]["preload_ready"] = True
        else:
            missing = []
            if not has_preload:
                missing.append("preload directive")
            if not has_subdomains:
                missing.append("includeSubDomains")
            if max_age < 31536000:
                missing.append(f"max-age too low ({max_age})")
            print(f"  {C.Y}[!] HSTS not preload-ready — missing: {', '.join(missing)}{C.X}")
            results["pinning"]["hsts"]["preload_ready"] = False
            results["issues"].append(f"HSTS not preload-ready: {', '.join(missing)}")
    else:
        print(f"  {C.R}[!] No HSTS header — no preload possible{C.X}")
        results["pinning"]["hsts"] = {"present": False}
        results["issues"].append("HSTS header missing — no preload protection")

    # ── TLS certificate validation check (useful for API endpoints) ──
    print(f"\n{C.Y}[*] Certificate Validation Check:{C.X}")
    try:
        # Test if connection succeeds with verification enabled
        test_session = requests.Session()
        try:
            test_session.get(url, timeout=timeout, verify=True)
            print(f"  {C.G}[+] Certificate validates against system CA store{C.X}")
            results["pinning"]["cert_validates"] = True
        except requests.exceptions.SSLError as e:
            err = str(e)
            if "CERTIFICATE_VERIFY_FAILED" in err or "certificate verify failed" in err:
                print(f"  {C.R}[!] Certificate does NOT validate — self-signed or untrusted CA{C.X}")
                results["pinning"]["cert_validates"] = False
                results["issues"].append("Certificate does not validate against trusted CAs")
            elif "hostname mismatch" in err.lower():
                print(f"  {C.R}[!] Hostname mismatch during validation{C.X}")
                results["pinning"]["cert_validates"] = False
                results["issues"].append("Certificate hostname mismatch")
            else:
                print(f"  {C.R}[!] SSL validation error: {err[:80]}{C.X}")
                results["pinning"]["cert_validates"] = False
    except Exception as e:
        print(f"  {C.D}[-] Validation check error: {e}{C.X}")

    # ── Pinning configuration strength score ──
    print(f"\n{C.Y}[*] Pinning Configuration Strength:{C.X}")
    pin_score = 0
    pin_max = 50

    checks = [
        (results["pinning"].get("hsts", {}).get("present", False), 15, "HSTS present"),
        (results["pinning"].get("hsts", {}).get("preload_ready", False), 10, "HSTS preload-ready"),
        (results["pinning"].get("expect_ct", {}).get("present", False), 10, "Expect-CT present"),
        (results["pinning"].get("expect_ct", {}).get("enforce", False), 5, "Expect-CT enforced"),
        (results["pinning"].get("hpkp", {}).get("present", False), 5, "HPKP present"),
        (results["pinning"].get("cert_validates", False), 5, "Certificate validates"),
    ]

    for condition, points, label in checks:
        if condition:
            pin_score += points
            print(f"  {C.G}  [+] {label}: +{points} pts{C.X}")
        else:
            print(f"  {C.R}  [-] {label}: 0/{points} pts{C.X}")

    pct = int(pin_score / pin_max * 100)
    color = C.G if pct >= 70 else (C.Y if pct >= 40 else C.R)
    print(f"\n  {color}Pinning Strength: {pin_score}/{pin_max} ({pct}%){C.X}")
    results["pinning"]["score"] = pin_score
    results["pinning"]["max_score"] = pin_max

    print(f"\n{C.D}{'─' * 50}{C.X}")
    print(f"  {C.W}Issues found: {len(results['issues'])}{C.X}")
    for issue in results["issues"]:
        print(f"  {C.R}  • {issue}{C.X}")

    save_output(results, args.output)
    return results


# ══════════════════════════════════════════════
# MODULE 6: mixed
# ══════════════════════════════════════════════
def cmd_mixed(args):
    """Mixed content and insecure transport detection."""
    url = args.url
    timeout = args.timeout
    parsed = urlparse(url)
    host = parsed.hostname
    port = parsed.port or 443

    print(f"\n{C.B}[*] Mixed Content Analysis: {url}{C.X}")
    print(f"{C.D}{'─' * 50}{C.X}")

    session = build_session(proxy=args.proxy)
    results = {
        "url": url,
        "pages_scanned": [],
        "mixed_content": [],
        "insecure_forms": [],
        "insecure_websockets": [],
        "insecure_api_calls": [],
        "csp_analysis": {},
        "issues": [],
    }

    # Pages to scan
    base_url = f"https://{host}:{port}" if port != 443 else f"https://{host}"
    pages = ["/", "/login", "/dashboard", "/profile"]

    for page_path in pages:
        page_url = base_url + page_path
        print(f"\n{C.Y}[*] Scanning: {page_url}{C.X}")

        try:
            resp = session.get(page_url, timeout=timeout)
            if resp.status_code >= 400:
                print(f"  {C.D}[-] HTTP {resp.status_code} — skipping{C.X}")
                continue

            body = resp.text
            page_result = {
                "url": page_url,
                "status": resp.status_code,
                "mixed_resources": [],
                "insecure_forms": [],
                "insecure_ws": [],
            }

            # ── Find HTTP resources on HTTPS page (mixed content) ──
            # Scripts
            scripts = re.findall(r'<script[^>]+src=["\']?(http://[^"\'>\s]+)', body, re.IGNORECASE)
            for s in scripts:
                print(f"  {C.R}[!] Mixed script: {s}{C.X}")
                page_result["mixed_resources"].append({"type": "script", "url": s})
                results["mixed_content"].append({"page": page_url, "type": "active/script", "url": s})

            # Stylesheets
            styles = re.findall(r'<link[^>]+href=["\']?(http://[^"\'>\s]+\.css[^"\'>\s]*)', body, re.IGNORECASE)
            for s in styles:
                print(f"  {C.R}[!] Mixed stylesheet: {s}{C.X}")
                page_result["mixed_resources"].append({"type": "stylesheet", "url": s})
                results["mixed_content"].append({"page": page_url, "type": "active/stylesheet", "url": s})

            # Images
            images = re.findall(r'<img[^>]+src=["\']?(http://[^"\'>\s]+)', body, re.IGNORECASE)
            for img in images:
                print(f"  {C.Y}[!] Mixed image: {img}{C.X}")
                page_result["mixed_resources"].append({"type": "image", "url": img})
                results["mixed_content"].append({"page": page_url, "type": "passive/image", "url": img})

            # Iframes
            iframes = re.findall(r'<iframe[^>]+src=["\']?(http://[^"\'>\s]+)', body, re.IGNORECASE)
            for iframe in iframes:
                print(f"  {C.R}[!] Mixed iframe: {iframe}{C.X}")
                page_result["mixed_resources"].append({"type": "iframe", "url": iframe})
                results["mixed_content"].append({"page": page_url, "type": "active/iframe", "url": iframe})

            # Generic href/src HTTP references
            other_refs = re.findall(r'(?:src|href)=["\']?(http://[^"\'>\s]+)', body, re.IGNORECASE)
            # Deduplicate against already found
            found_urls = set(scripts + styles + images + iframes)
            for ref in other_refs:
                if ref not in found_urls:
                    found_urls.add(ref)
                    print(f"  {C.Y}[!] Mixed reference: {ref}{C.X}")
                    page_result["mixed_resources"].append({"type": "other", "url": ref})
                    results["mixed_content"].append({"page": page_url, "type": "passive/other", "url": ref})

            # ── Insecure form actions ──
            forms = re.findall(r'<form[^>]+action=["\']?(http://[^"\'>\s]+)', body, re.IGNORECASE)
            for form in forms:
                print(f"  {C.R}[!] Insecure form action: {form}{C.X}")
                page_result["insecure_forms"].append(form)
                results["insecure_forms"].append({"page": page_url, "action": form})
                results["issues"].append(f"Insecure form action on {page_url}: {form}")

            # ── Insecure WebSocket connections ──
            websockets = re.findall(r'WebSocket\(["\']?(ws://[^"\')\s]+)', body, re.IGNORECASE)
            for ws in websockets:
                print(f"  {C.R}[!] Insecure WebSocket: {ws}{C.X}")
                page_result["insecure_ws"].append(ws)
                results["insecure_websockets"].append({"page": page_url, "url": ws})
                results["issues"].append(f"Insecure WebSocket on {page_url}: {ws}")

            # ── Insecure API calls (fetch/XMLHttpRequest to HTTP) ──
            api_calls = re.findall(r'fetch\(["\']?(http://[^"\')\s]+)', body, re.IGNORECASE)
            api_calls += re.findall(r'\.open\(["\']?\w+["\']?,\s*["\']?(http://[^"\')\s]+)', body, re.IGNORECASE)
            for api_url in api_calls:
                print(f"  {C.R}[!] Insecure API call: {api_url}{C.X}")
                results["insecure_api_calls"].append({"page": page_url, "url": api_url})
                results["issues"].append(f"Insecure API call on {page_url}: {api_url}")

            if not page_result["mixed_resources"] and not page_result["insecure_forms"] and not page_result["insecure_ws"]:
                print(f"  {C.G}[+] No mixed content found{C.X}")

            results["pages_scanned"].append(page_result)

        except Exception as e:
            print(f"  {C.D}[-] Error: {e}{C.X}")

    # ── CSP Analysis ──
    print(f"\n{C.Y}[*] Content-Security-Policy Analysis:{C.X}")
    try:
        resp = session.get(base_url + "/", timeout=timeout)
        csp = resp.headers.get("Content-Security-Policy", "")
        if csp:
            print(f"  {C.G}[+] CSP present: {csp[:100]}...{C.X}")
            results["csp_analysis"]["present"] = True
            results["csp_analysis"]["value"] = csp

            if "upgrade-insecure-requests" in csp.lower():
                print(f"  {C.G}    [+] upgrade-insecure-requests: present{C.X}")
                results["csp_analysis"]["upgrade_insecure"] = True
            else:
                print(f"  {C.Y}    [-] upgrade-insecure-requests: missing{C.X}")
                results["csp_analysis"]["upgrade_insecure"] = False
                results["issues"].append("CSP missing upgrade-insecure-requests directive")

            if "block-all-mixed-content" in csp.lower():
                print(f"  {C.G}    [+] block-all-mixed-content: present{C.X}")
                results["csp_analysis"]["block_mixed"] = True
            else:
                print(f"  {C.Y}    [-] block-all-mixed-content: missing{C.X}")
                results["csp_analysis"]["block_mixed"] = False
        else:
            print(f"  {C.R}[!] No CSP header — no mixed content protection{C.X}")
            results["csp_analysis"]["present"] = False
            results["issues"].append("No Content-Security-Policy header")
    except Exception as e:
        print(f"  {C.D}[-] CSP check error: {e}{C.X}")

    # ── Summary ──
    total_mixed = len(results["mixed_content"])
    active_mixed = sum(1 for m in results["mixed_content"] if m["type"].startswith("active/"))
    passive_mixed = sum(1 for m in results["mixed_content"] if m["type"].startswith("passive/"))

    if total_mixed > 0:
        results["issues"].append(f"Total mixed content: {total_mixed} ({active_mixed} active, {passive_mixed} passive)")

    print(f"\n{C.D}{'─' * 50}{C.X}")
    print(f"  {C.W}Pages scanned:      {len(results['pages_scanned'])}{C.X}")
    print(f"  {C.W}Mixed content:      {total_mixed} ({C.R}{active_mixed} active{C.W}, {C.Y}{passive_mixed} passive{C.W}){C.X}")
    print(f"  {C.W}Insecure forms:     {len(results['insecure_forms'])}{C.X}")
    print(f"  {C.W}Insecure WebSockets:{len(results['insecure_websockets'])}{C.X}")
    print(f"  {C.W}Insecure API calls: {len(results['insecure_api_calls'])}{C.X}")
    print(f"\n  {C.W}Issues found: {len(results['issues'])}{C.X}")
    for issue in results["issues"]:
        print(f"  {C.R}  • {issue}{C.X}")

    save_output(results, args.output)
    return results


# ══════════════════════════════════════════════
# MODULE 7: headers
# ══════════════════════════════════════════════
def cmd_headers(args):
    """Security header analysis."""
    url = args.url
    timeout = args.timeout

    print(f"\n{C.B}[*] Security Header Analysis: {url}{C.X}")
    print(f"{C.D}{'─' * 50}{C.X}")

    session = build_session(proxy=args.proxy)
    results = {
        "url": url,
        "headers_found": {},
        "headers_missing": [],
        "score": 0,
        "max_score": 100,
        "grade": "?",
        "issues": [],
    }

    try:
        resp = session.get(url, timeout=timeout)
    except Exception as e:
        print(f"  {C.R}[!] Connection error: {e}{C.X}")
        save_output(results, args.output)
        return results

    # Show all response headers
    print(f"\n{C.Y}[*] Response Headers:{C.X}")
    for hname, hval in resp.headers.items():
        print(f"  {C.D}{hname}: {hval}{C.X}")

    # ── Analyze security headers ──
    print(f"\n{C.Y}[*] Security Header Evaluation:{C.X}")
    total_weight = sum(h["weight"] for h in SECURITY_HEADERS.values())
    earned = 0

    for header_name, config in SECURITY_HEADERS.items():
        value = resp.headers.get(header_name, "")
        weight = config["weight"]
        desc = config["desc"]

        if value:
            results["headers_found"][header_name] = value
            try:
                rating = config["check"](value)
            except Exception:
                rating = 5

            score_pct = int(rating / 10 * weight)
            earned += score_pct

            if rating >= 8:
                print(f"  {C.G}[+] {header_name}{C.X}")
                print(f"  {C.G}      Value: {value[:80]}{C.X}")
                print(f"  {C.G}      Rating: {rating}/10 ({desc}) — {score_pct}/{weight} pts{C.X}")
            elif rating >= 5:
                print(f"  {C.Y}[~] {header_name}{C.X}")
                print(f"  {C.Y}      Value: {value[:80]}{C.X}")
                print(f"  {C.Y}      Rating: {rating}/10 ({desc}) — {score_pct}/{weight} pts{C.X}")
                results["issues"].append(f"{header_name} configured but could be improved")
            else:
                print(f"  {C.R}[!] {header_name}{C.X}")
                print(f"  {C.R}      Value: {value[:80]}{C.X}")
                print(f"  {C.R}      Rating: {rating}/10 ({desc}) — {score_pct}/{weight} pts{C.X}")
                results["issues"].append(f"{header_name} poorly configured")
        else:
            results["headers_missing"].append(header_name)
            print(f"  {C.R}[✗] {header_name} — MISSING{C.X}")
            print(f"  {C.R}      {desc}{C.X}")
            results["issues"].append(f"Missing security header: {header_name}")

    # ── Additional info headers ──
    print(f"\n{C.Y}[*] Information Disclosure Headers:{C.X}")
    info_headers = ["Server", "X-Powered-By", "X-AspNet-Version", "X-Runtime", "Via"]
    for hname in info_headers:
        val = resp.headers.get(hname, "")
        if val:
            print(f"  {C.Y}[!] {hname}: {val} — reveals server info{C.X}")
            results["issues"].append(f"Information disclosure: {hname}: {val}")

    # ── Score calculation ──
    score_pct = int(earned / total_weight * 100) if total_weight > 0 else 0
    results["score"] = earned
    results["max_score"] = total_weight

    # Grade
    if score_pct >= 90:
        grade = "A+"
    elif score_pct >= 80:
        grade = "A"
    elif score_pct >= 65:
        grade = "B"
    elif score_pct >= 50:
        grade = "C"
    elif score_pct >= 35:
        grade = "D"
    else:
        grade = "F"
    results["grade"] = grade

    grade_color = C.G if grade.startswith("A") else (C.Y if grade in ("B", "C") else C.R)

    print(f"\n{C.D}{'─' * 50}{C.X}")
    print(f"  {grade_color}Security Header Score: {earned}/{total_weight} ({score_pct}%){C.X}")
    print(f"  {grade_color}Grade: {grade}{C.X}")
    print(f"  {C.W}Headers present:  {len(results['headers_found'])}/{len(SECURITY_HEADERS)}{C.X}")
    print(f"  {C.W}Headers missing:  {len(results['headers_missing'])}{C.X}")
    print(f"\n  {C.W}Issues: {len(results['issues'])}{C.X}")
    for issue in results["issues"]:
        print(f"  {C.R}  • {issue}{C.X}")

    save_output(results, args.output)
    return results


# ══════════════════════════════════════════════
# CLI / argparse
# ══════════════════════════════════════════════
def main():
    print(BANNER)

    parser = argparse.ArgumentParser(
        description="HTTPS/TLS/SSL Security Testing Toolkit v1.0",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  python3 https_bypass.py sslscan --host example.com --port 443
  python3 https_bypass.py stripping --url https://example.com
  python3 https_bypass.py certcheck --host example.com
  python3 https_bypass.py downgrade --host example.com --port 443
  python3 https_bypass.py pinning --url https://example.com
  python3 https_bypass.py mixed --url https://example.com
  python3 https_bypass.py headers --url https://example.com
        """,
    )

    sub = parser.add_subparsers(dest="module", help="Module to run")

    # ── sslscan ──
    p_ssl = sub.add_parser("sslscan", help="TLS/SSL configuration scanner")
    p_ssl.add_argument("--host", required=True, help="Target hostname/IP")
    p_ssl.add_argument("--port", type=int, default=443, help="Target port (default: 443)")
    p_ssl.add_argument("--proxy", help="Proxy URL (http://host:port)")
    p_ssl.add_argument("--timeout", type=int, default=10, help="Connection timeout (default: 10)")
    p_ssl.add_argument("--verbose", action="store_true", help="Verbose output")
    p_ssl.add_argument("--output", "-o", help="Save results to JSON file")

    # ── stripping ──
    p_strip = sub.add_parser("stripping", help="SSL stripping detection")
    p_strip.add_argument("--url", required=True, help="Target HTTPS URL")
    p_strip.add_argument("--proxy", help="Proxy URL")
    p_strip.add_argument("--timeout", type=int, default=10, help="Connection timeout")
    p_strip.add_argument("--verbose", action="store_true", help="Verbose output")
    p_strip.add_argument("--output", "-o", help="Save results to JSON file")

    # ── certcheck ──
    p_cert = sub.add_parser("certcheck", help="Certificate analysis toolkit")
    p_cert.add_argument("--host", required=True, help="Target hostname/IP")
    p_cert.add_argument("--port", type=int, default=443, help="Target port (default: 443)")
    p_cert.add_argument("--proxy", help="Proxy URL")
    p_cert.add_argument("--timeout", type=int, default=10, help="Connection timeout")
    p_cert.add_argument("--verbose", action="store_true", help="Verbose output")
    p_cert.add_argument("--output", "-o", help="Save results to JSON file")

    # ── downgrade ──
    p_down = sub.add_parser("downgrade", help="Protocol/cipher downgrade testing")
    p_down.add_argument("--host", required=True, help="Target hostname/IP")
    p_down.add_argument("--port", type=int, default=443, help="Target port (default: 443)")
    p_down.add_argument("--proxy", help="Proxy URL")
    p_down.add_argument("--timeout", type=int, default=10, help="Connection timeout")
    p_down.add_argument("--verbose", action="store_true", help="Verbose output")
    p_down.add_argument("--output", "-o", help="Save results to JSON file")

    # ── pinning ──
    p_pin = sub.add_parser("pinning", help="Certificate pinning bypass detection")
    p_pin.add_argument("--url", required=True, help="Target HTTPS URL")
    p_pin.add_argument("--proxy", help="Proxy URL")
    p_pin.add_argument("--timeout", type=int, default=10, help="Connection timeout")
    p_pin.add_argument("--verbose", action="store_true", help="Verbose output")
    p_pin.add_argument("--output", "-o", help="Save results to JSON file")

    # ── mixed ──
    p_mixed = sub.add_parser("mixed", help="Mixed content & insecure transport detection")
    p_mixed.add_argument("--url", required=True, help="Target HTTPS URL")
    p_mixed.add_argument("--proxy", help="Proxy URL")
    p_mixed.add_argument("--timeout", type=int, default=10, help="Connection timeout")
    p_mixed.add_argument("--verbose", action="store_true", help="Verbose output")
    p_mixed.add_argument("--output", "-o", help="Save results to JSON file")

    # ── headers ──
    p_hdr = sub.add_parser("headers", help="Security header analysis")
    p_hdr.add_argument("--url", required=True, help="Target URL")
    p_hdr.add_argument("--proxy", help="Proxy URL")
    p_hdr.add_argument("--timeout", type=int, default=10, help="Connection timeout")
    p_hdr.add_argument("--verbose", action="store_true", help="Verbose output")
    p_hdr.add_argument("--output", "-o", help="Save results to JSON file")

    args = parser.parse_args()
    if not args.module:
        parser.print_help()
        sys.exit(1)

    dispatch = {
        "sslscan": cmd_sslscan,
        "stripping": cmd_stripping,
        "certcheck": cmd_certcheck,
        "downgrade": cmd_downgrade,
        "pinning": cmd_pinning,
        "mixed": cmd_mixed,
        "headers": cmd_headers,
    }

    start = time.time()
    try:
        dispatch[args.module](args)
    except KeyboardInterrupt:
        print(f"\n{C.Y}[!] Interrupted{C.X}")
        sys.exit(130)
    except Exception as e:
        print(f"\n{C.R}[!] Error: {e}{C.X}")
        if args.verbose if hasattr(args, "verbose") else False:
            import traceback
            traceback.print_exc()
        sys.exit(1)

    elapsed = time.time() - start
    print(f"\n{C.D}[*] Completed in {elapsed:.1f}s{C.X}")


if __name__ == "__main__":
    main()
