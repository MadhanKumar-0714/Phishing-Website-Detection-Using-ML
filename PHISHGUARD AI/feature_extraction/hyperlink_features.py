"""
PhishGuard AI - Hyperlink Feature Extraction Module
Module: feature_extraction/hyperlink_features.py

Parses HTML anchor tags (<a href="...">) and external stylesheets (<link rel="stylesheet">)
to compute internal vs external hyperlink ratios and safe anchor percentages.
"""

from urllib.parse import urlparse
from bs4 import BeautifulSoup


def extract_hyperlink_features(url: str, soup: BeautifulSoup = None, redirects_count: int = 0, is_ext_redirect: int = 0) -> dict:
    """
    Computes hyperlink distribution metrics from the parsed HTML DOM.
    If HTML is unavailable (e.g. timeout), returns conservative neutral baselines.
    """
    if soup is None:
        return {
            "nb_hyperlinks": 0,
            "ratio_intHyperlinks": 0.0,
            "ratio_extHyperlinks": 0.0,
            "nb_extCSS": 0,
            "ratio_extRedirection": 0.0,
            "ratio_extErrors": 0.0,
            "safe_anchor": 0.0,
            "nb_redirection": redirects_count,
            "nb_external_redirection": is_ext_redirect
        }

    parsed_target = urlparse(url)
    target_host = (parsed_target.hostname or "").lower()

    # Find all anchor tags
    anchors = soup.find_all("a", href=True)
    nb_hyperlinks = len(anchors)

    int_links = 0
    ext_links = 0
    null_or_unsafe_links = 0

    for a in anchors:
        href = a["href"].strip()
        
        # Check unsafe anchors (#, javascript:, empty)
        if not href or href == "#" or href.lower().startswith("javascript:") or href == "#;":
            null_or_unsafe_links += 1
            continue

        parsed_href = urlparse(href)
        href_host = (parsed_href.hostname or "").lower()

        # If no host or matches current host -> internal
        if not href_host or href_host == target_host or href_host.endswith("." + target_host):
            int_links += 1
        else:
            ext_links += 1

    # Ratios
    ratio_intHyperlinks = round(int_links / nb_hyperlinks, 6) if nb_hyperlinks > 0 else 0.0
    ratio_extHyperlinks = round(ext_links / nb_hyperlinks, 6) if nb_hyperlinks > 0 else 0.0

    # Safe anchor ratio (percentage of non-unsafe anchors)
    safe_anchor = round(((nb_hyperlinks - null_or_unsafe_links) / nb_hyperlinks) * 100, 2) if nb_hyperlinks > 0 else 100.0

    # Count external CSS links
    css_links = soup.find_all("link", rel=lambda r: r and "stylesheet" in r)
    nb_extCSS = 0
    for link in css_links:
        href = link.get("href", "")
        parsed_css = urlparse(href)
        if parsed_css.hostname and parsed_css.hostname.lower() != target_host:
            nb_extCSS += 1

    return {
        "nb_hyperlinks": nb_hyperlinks,
        "ratio_intHyperlinks": ratio_intHyperlinks,
        "ratio_extHyperlinks": ratio_extHyperlinks,
        "nb_extCSS": nb_extCSS,
        "ratio_extRedirection": 0.0,
        "ratio_extErrors": 0.0,
        "safe_anchor": safe_anchor,
        "nb_redirection": redirects_count,
        "nb_external_redirection": is_ext_redirect
    }

