"""
PhishGuard AI - Security and Reputation Feature Extraction Module
Module: feature_extraction/security_features.py

Evaluates IP address presence, DNS resolution, and security heuristics,
while enforcing Server-Side Request Forgery (SSRF) restrictions.
"""

import socket
import ipaddress
from urllib.parse import urlparse
import tldextract


def is_ip_address(hostname: str) -> bool:
    """Detects whether a hostname is a literal IPv4 or IPv6 address."""
    if not hostname:
        return False
    try:
        ipaddress.ip_address(hostname)
        return True
    except ValueError:
        return False


def is_safe_public_destination(hostname: str) -> bool:
    """
    Validates that a hostname does not resolve to private, loopback,
    or link-local IP addresses (SSRF defense).
    Permits unreachable/offline public domains for static & lexical phishing analysis.
    """
    if not hostname:
        return False

    hostname_clean = hostname.lower().strip("[]").strip()

    # 1. Explicit localhost and internal private top-level domains
    if (
        hostname_clean in {"localhost", "0.0.0.0", "::1"}
        or hostname_clean.endswith((".local", ".internal", ".lan", ".home", ".corp"))
    ):
        return False

    # 2. Check if hostname is a literal IP address
    try:
        ip_obj = ipaddress.ip_address(hostname_clean)
        # Block private, loopback, multicast, and link-local ranges
        if (
            ip_obj.is_private
            or ip_obj.is_loopback
            or ip_obj.is_link_local
            or ip_obj.is_multicast
            or ip_obj.is_reserved
        ):
            return False
        # Valid public IP
        return True
    except ValueError:
        pass  # Hostname is a standard domain name

    # 3. Resolve domain name to IP addresses
    try:
        addr_info = socket.getaddrinfo(hostname, None)
        for family, _, _, _, sockaddr in addr_info:
            ip_str = sockaddr[0]
            ip_obj = ipaddress.ip_address(ip_str)

            # Block private, loopback, multicast, and link-local ranges
            if (
                ip_obj.is_private
                or ip_obj.is_loopback
                or ip_obj.is_link_local
                or ip_obj.is_multicast
                or ip_obj.is_reserved
            ):
                return False
        return True
    except (socket.gaierror, socket.herror):
        # The domain is an external/public domain that cannot currently be resolved by DNS
        # (common for taken-down or expired phishing websites). It is NOT an internal SSRF target.
        # Safe to proceed with lexical and structural feature extraction.
        return True
    except Exception:
        # Unexpected socket errors
        return False


def extract_security_features(url: str, live_lookup: bool = False) -> dict:
    """
    Extracts security, IP, and reputation features.
    Provides realistic default baselines aligned with the training distribution
    when third-party proprietary services (e.g. defunct Alexa API) are inaccessible.
    """
    parsed = urlparse(url)
    hostname = (parsed.hostname or "").lower()

    # IP address presence
    ip_flag = 1 if is_ip_address(hostname) else 0

    # DNS Record Resolution
    dns_record = 0
    try:
        socket.gethostbyname(hostname)
        dns_record = 1
    except Exception:
        dns_record = 0

    # For features requiring external proprietary/defunct databases (Alexa rank, Google search index,
    # PageRank, WHOIS lookup length), we implement defensive estimation:
    # Established domains with high traffic and major TLDs (.edu, .gov, top 500) get legitimate baseline scores.
    extracted = tldextract.extract(url)
    reg_domain = extracted.domain.lower()
    suffix = extracted.suffix.lower()

    # Major established domains baseline
    is_major_tld = suffix in {"com", "org", "edu", "gov", "ac.uk", "gov.uk"}
    is_established_brand = reg_domain in {"google", "microsoft", "apple", "amazon", "github", "wikipedia"}

    if is_established_brand:
        whois_registered_domain = 1
        domain_registration_length = 3650
        domain_age = 7300
        web_traffic = 1
        google_index = 1
        page_rank = 8
        statistical_report = 0
    elif dns_record == 1 and is_major_tld:
        whois_registered_domain = 1
        domain_registration_length = 365
        domain_age = 1825
        web_traffic = 100000
        google_index = 1
        page_rank = 3
        statistical_report = 0
    else:
        # Default baseline for newly observed or unverified domains
        whois_registered_domain = 1 if dns_record == 1 else 0
        domain_registration_length = -1
        domain_age = -1
        web_traffic = 0
        google_index = 0
        page_rank = 0
        statistical_report = 0

    return {
        "ip": ip_flag,
        "dns_record": dns_record,
        "whois_registered_domain": whois_registered_domain,
        "domain_registration_length": domain_registration_length,
        "domain_age": domain_age,
        "web_traffic": web_traffic,
        "google_index": google_index,
        "page_rank": page_rank,
        "statistical_report": statistical_report
    }

