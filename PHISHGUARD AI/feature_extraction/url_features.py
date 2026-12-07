"""
PhishGuard AI - URL Lexical Feature Extraction Module
Module: feature_extraction/url_features.py

Extracts lexical, character distribution, and sub-token length features
directly from the URL string without network interaction.
"""

import re
from urllib.parse import urlparse

# Well-known URL shortening domains
SHORTENING_SERVICES = {
    "bit.ly", "goo.gl", "tinyurl.com", "t.co", "is.gd", "cli.gs", "ow.ly",
    "yfrog.com", "migre.me", "ff.im", "tiny.cc", "url4.eu", "twit.ac", "su.pr",
    "twurl.nl", "snipurl.com", "short.to", "budurl.com", "ping.fm", "post.ly",
    "just.as", "bkite.com", "snipr.com", "fic.kr", "loopt.us", "doiop.com",
    "short.ie", "kl.am", "wp.me", "rubyurl.com", "om.ly", "to.ly", "bit.do",
    "t.ly", "cutt.ly", "rb.gy"
}

# High-frequency phishing trigger keywords
PHISH_HINTS = [
    "login", "signin", "verify", "update", "secure", "account", "banking",
    "confirm", "password", "webscr", "ebayisapi", "paypal", "cmd=", "dispatch="
]


def extract_url_features(url: str) -> dict:
    """
    Extracts purely lexical and syntactic features from the URL string.
    """
    parsed = urlparse(url)
    path = parsed.path
    query = parsed.query
    path_and_query = path + ("?" + query if query else "")

    # Basic character counts
    length_url = len(url)
    nb_dots = url.count(".")
    nb_hyphens = url.count("-")
    nb_at = url.count("@")
    nb_qm = url.count("?")
    nb_and = url.count("&")
    nb_eq = url.count("=")
    nb_underscore = url.count("_")
    nb_tilde = url.count("~")
    nb_percent = url.count("%")
    nb_slash = url.count("/")
    nb_star = url.count("*")
    nb_colon = url.count(":")
    nb_comma = url.count(",")
    nb_semicolumn = url.count(";")
    nb_dollar = url.count("$")
    nb_space = url.count(" ") + url.count("%20")

    # Tokens and special sequences
    nb_www = 1 if "www" in url.lower() else 0
    nb_com = 1 if ".com" in url.lower() else 0

    # Count double slashes outside the protocol specification
    url_without_scheme = re.sub(r"^https?://", "", url, flags=re.IGNORECASE)
    nb_dslash = 1 if "//" in url_without_scheme else 0

    # Protocol anomalies in path
    http_in_path = 1 if "http" in path.lower() else 0
    https_token = 1 if "https" in url_without_scheme.lower() else 0

    # Numeric ratio in URL
    digits_count = sum(c.isdigit() for c in url)
    ratio_digits_url = round(digits_count / length_url, 6) if length_url > 0 else 0.0

    # Shortening service check
    hostname_clean = parsed.hostname.lower() if parsed.hostname else ""
    shortening_service = 1 if any(hostname_clean == s or hostname_clean.endswith("." + s) for s in SHORTENING_SERVICES) else 0

    # Common path executable or dynamic extensions
    path_extension = 1 if re.search(r"\.(php|html|htm|asp|aspx|jsp|cgi|exe|bin)$", path.lower()) else 0

    # Phishing hint keyword frequency
    phish_hints_count = sum(1 for hint in PHISH_HINTS if hint in url.lower())

    # Raw word sub-token statistics
    words_raw = [w for w in re.split(r"[^a-zA-Z0-9]", url) if len(w) > 0]
    length_words_raw = len(words_raw)

    if words_raw:
        shortest_words_raw = min(len(w) for w in words_raw)
        longest_words_raw = max(len(w) for w in words_raw)
        avg_words_raw = round(sum(len(w) for w in words_raw) / length_words_raw, 6)
    else:
        shortest_words_raw = 0
        longest_words_raw = 0
        avg_words_raw = 0.0

    # Character repeat heuristic (consecutive identical characters)
    max_char_repeat = 0
    if len(url) > 1:
        current_repeat = 1
        for i in range(1, len(url)):
            if url[i] == url[i - 1]:
                current_repeat += 1
                if current_repeat > max_char_repeat:
                    max_char_repeat = current_repeat
            else:
                current_repeat = 1
    char_repeat = max_char_repeat

    return {
        "length_url": length_url,
        "nb_dots": nb_dots,
        "nb_hyphens": nb_hyphens,
        "nb_at": nb_at,
        "nb_qm": nb_qm,
        "nb_and": nb_and,
        "nb_eq": nb_eq,
        "nb_underscore": nb_underscore,
        "nb_tilde": nb_tilde,
        "nb_percent": nb_percent,
        "nb_slash": nb_slash,
        "nb_star": nb_star,
        "nb_colon": nb_colon,
        "nb_comma": nb_comma,
        "nb_semicolumn": nb_semicolumn,
        "nb_dollar": nb_dollar,
        "nb_space": nb_space,
        "nb_www": nb_www,
        "nb_com": nb_com,
        "nb_dslash": nb_dslash,
        "http_in_path": http_in_path,
        "https_token": https_token,
        "ratio_digits_url": ratio_digits_url,
        "shortening_service": shortening_service,
        "path_extension": path_extension,
        "phish_hints": phish_hints_count,
        "length_words_raw": length_words_raw,
        "char_repeat": char_repeat,
        "shortest_words_raw": shortest_words_raw,
        "longest_words_raw": longest_words_raw,
        "avg_words_raw": avg_words_raw
    }

