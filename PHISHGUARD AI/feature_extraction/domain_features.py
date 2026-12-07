"""
PhishGuard AI - Domain Feature Extraction Module
Module: feature_extraction/domain_features.py

Extracts domain, hostname, subdomain, and brand spoofing characteristics
using tldextract and linguistic sub-token analysis.
"""

import re
import math
from urllib.parse import urlparse
import tldextract

# Suspicious or frequently abused free/low-cost Top-Level Domains (TLDs)
SUSPICIOUS_TLDS = {
    "xyz", "top", "club", "work", "fit", "kim", "gq", "tk", "ml", "ga",
    "cf", "buzz", "rest", "bar", "live", "icu", "site", "online", "surf"
}

# High-profile brands frequently targeted by phishing campaigns
RECOGNIZED_BRANDS = [
    "paypal", "apple", "microsoft", "google", "amazon", "facebook", "netflix",
    "instagram", "whatsapp", "wellsfargo", "chase", "bankofamerica", "citibank",
    "ebay", "yahoo", "dropbox", "linkedin", "adobe", "secureupdate"
]


def _shannon_entropy(s: str) -> float:
    """Calculates the Shannon entropy of a string."""
    if not s:
        return 0.0
    prob = [float(s.count(c)) / len(s) for c in set(s)]
    return -sum(p * math.log2(p) for p in prob)


def extract_domain_features(url: str) -> dict:
    """
    Extracts structural domain and brand-oriented features.
    """
    parsed = urlparse(url)
    hostname = (parsed.hostname or "").lower()
    path = parsed.path or ""

    # tldextract cleanly parses subdomain, domain, and suffix
    extracted = tldextract.extract(url)
    subdomain = extracted.subdomain.lower()
    registered_domain = extracted.domain.lower()
    suffix = extracted.suffix.lower()

    # Hostname length and digit ratio
    length_hostname = len(hostname)
    digits_host = sum(c.isdigit() for c in hostname)
    ratio_digits_host = round(digits_host / length_hostname, 6) if length_hostname > 0 else 0.0

    # Punycode check (internationalized domain spoofing)
    punycode = 1 if "xn--" in hostname else 0

    # Non-standard port check
    port = 1 if parsed.port and parsed.port not in (80, 443) else 0

    # TLD presence anomalies
    tld_in_path = 1 if suffix and (f".{suffix}" in path.lower() or suffix in path.lower().split("/")) else 0
    tld_in_subdomain = 1 if suffix and (f".{suffix}" in subdomain or suffix in subdomain.split(".")) else 0

    # Subdomain count
    if subdomain:
        sub_tokens = [s for s in subdomain.split(".") if s]
        nb_subdomains = len(sub_tokens)
    else:
        nb_subdomains = 0

    # Abnormal subdomain heuristic (e.g. multiple dots, or embedded tokens)
    abnormal_subdomain = 1 if nb_subdomains > 1 or any(len(t) > 20 for t in subdomain.split(".")) else 0

    # Prefix/Suffix (hyphen in registered domain or hostname)
    prefix_suffix = 1 if "-" in registered_domain or "-" in hostname else 0

    # Random domain heuristic (entropy or excessive consonant sequences)
    entropy = _shannon_entropy(registered_domain)
    random_domain = 1 if (entropy > 3.8 and len(registered_domain) > 10) or re.search(r"[bcdfghjklmnpqrstvwxyz]{6,}", registered_domain) else 0

    # Word sub-token statistics on hostname
    host_words = [w for w in re.split(r"[^a-zA-Z0-9]", hostname) if len(w) > 0]
    if host_words:
        shortest_word_host = min(len(w) for w in host_words)
        longest_word_host = max(len(w) for w in host_words)
        avg_word_host = round(sum(len(w) for w in host_words) / len(host_words), 6)
    else:
        shortest_word_host = 0
        longest_word_host = 0
        avg_word_host = 0.0

    # Word sub-token statistics on path
    path_words = [w for w in re.split(r"[^a-zA-Z0-9]", path) if len(w) > 0]
    if path_words:
        shortest_word_path = min(len(w) for w in path_words)
        longest_word_path = max(len(w) for w in path_words)
        avg_word_path = round(sum(len(w) for w in path_words) / len(path_words), 6)
    else:
        shortest_word_path = 0
        longest_word_path = 0
        avg_word_path = 0.0

    # Brand spoofing checks
    domain_in_brand = 1 if any(b in registered_domain for b in RECOGNIZED_BRANDS) else 0
    brand_in_subdomain = 1 if any(b in subdomain for b in RECOGNIZED_BRANDS) else 0
    brand_in_path = 1 if any(b in path.lower() for b in RECOGNIZED_BRANDS) else 0

    # Suspicious TLD indicator
    suspecious_tld = 1 if suffix in SUSPICIOUS_TLDS else 0

    return {
        "length_hostname": length_hostname,
        "ratio_digits_host": ratio_digits_host,
        "punycode": punycode,
        "port": port,
        "tld_in_path": tld_in_path,
        "tld_in_subdomain": tld_in_subdomain,
        "abnormal_subdomain": abnormal_subdomain,
        "nb_subdomains": nb_subdomains,
        "prefix_suffix": prefix_suffix,
        "random_domain": random_domain,
        "shortest_word_host": shortest_word_host,
        "longest_word_host": longest_word_host,
        "avg_word_host": avg_word_host,
        "shortest_word_path": shortest_word_path,
        "longest_word_path": longest_word_path,
        "avg_word_path": avg_word_path,
        "domain_in_brand": domain_in_brand,
        "brand_in_subdomain": brand_in_subdomain,
        "brand_in_path": brand_in_path,
        "suspecious_tld": suspecious_tld
    }

