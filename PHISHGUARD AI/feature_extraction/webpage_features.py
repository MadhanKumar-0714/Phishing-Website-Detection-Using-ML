"""
PhishGuard AI - Webpage Content and DOM Feature Extraction Module
Module: feature_extraction/webpage_features.py

Parses HTML DOM elements, including title tags, login forms, iframes,
event handlers (onmouseover, contextmenu), and media resources.
"""

from urllib.parse import urlparse
from bs4 import BeautifulSoup
import tldextract


def extract_webpage_features(url: str, soup: BeautifulSoup = None, html_text: str = "") -> dict:
    """
    Extracts webpage DOM and content-based features.
    If HTML is unavailable (e.g. timeout), returns conservative neutral baselines.
    """
    if soup is None or not html_text:
        return {
            "login_form": 0,
            "external_favicon": 0,
            "links_in_tags": 0.0,
            "ratio_intMedia": 0.0,
            "ratio_extMedia": 0.0,
            "iframe": 0,
            "popup_window": 0,
            "onmouseover": 0,
            "right_clic": 0,
            "empty_title": 1,
            "domain_in_title": 0,
            "domain_with_copyright": 0
        }

    parsed = urlparse(url)
    target_host = (parsed.hostname or "").lower()
    extracted = tldextract.extract(url)
    reg_domain = extracted.domain.lower()

    # 1. Login form detection (form with password field)
    has_password_input = bool(soup.find("input", type=lambda t: t and t.lower() == "password"))
    login_form = 1 if has_password_input else 0

    # 2. External favicon detection
    favicon_tag = soup.find("link", rel=lambda r: r and any(i in r for i in ["icon", "shortcut icon"]))
    external_favicon = 0
    if favicon_tag and favicon_tag.get("href"):
        fav_href = favicon_tag["href"]
        parsed_fav = urlparse(fav_href)
        if parsed_fav.hostname and parsed_fav.hostname.lower() != target_host:
            external_favicon = 1

    # 3. Media resources (img, audio, video) internal vs external
    media_tags = soup.find_all(["img", "audio", "video", "source"], src=True)
    nb_media = len(media_tags)
    int_media = 0
    ext_media = 0

    for m in media_tags:
        src = m.get("src", "")
        parsed_src = urlparse(src)
        src_host = (parsed_src.hostname or "").lower()
        if not src_host or src_host == target_host or src_host.endswith("." + target_host):
            int_media += 1
        else:
            ext_media += 1

    ratio_intMedia = round(int_media / nb_media, 6) if nb_media > 0 else 0.0
    ratio_extMedia = round(ext_media / nb_media, 6) if nb_media > 0 else 0.0

    # 4. Links in meta, script, and link tags
    tag_links = soup.find_all(["meta", "script", "link"], href=True) + soup.find_all(["script"], src=True)
    total_tag_links = len(tag_links)
    ext_tag_links = 0
    for tl in tag_links:
        dest = tl.get("href") or tl.get("src") or ""
        parsed_dest = urlparse(dest)
        if parsed_dest.hostname and parsed_dest.hostname.lower() != target_host:
            ext_tag_links += 1
    links_in_tags = round((ext_tag_links / total_tag_links) * 100, 2) if total_tag_links > 0 else 0.0

    # 5. iframe check
    iframe = 1 if soup.find("iframe") else 0

    # 6. JavaScript popups & event handlers
    html_lower = html_text.lower()
    popup_window = 1 if ("window.open(" in html_lower or "alert(" in html_lower) else 0
    onmouseover = 1 if "onmouseover" in html_lower else 0
    right_clic = 1 if ("event.button==2" in html_lower or "contextmenu" in html_lower or "preventdefault()" in html_lower) else 0

    # 7. Title tag analysis
    title_tag = soup.find("title")
    title_text = title_tag.get_text().strip() if title_tag else ""
    empty_title = 1 if not title_text else 0
    domain_in_title = 1 if reg_domain and (reg_domain in title_text.lower()) else 0

    # 8. Copyright with domain
    domain_with_copyright = 0
    if ("©" in html_lower or "copyright" in html_lower or "&copy;" in html_lower) and reg_domain in html_lower:
        domain_with_copyright = 1

    return {
        "login_form": login_form,
        "external_favicon": external_favicon,
        "links_in_tags": links_in_tags,
        "ratio_intMedia": ratio_intMedia,
        "ratio_extMedia": ratio_extMedia,
        "iframe": iframe,
        "popup_window": popup_window,
        "onmouseover": onmouseover,
        "right_clic": right_clic,
        "empty_title": empty_title,
        "domain_in_title": domain_in_title,
        "domain_with_copyright": domain_with_copyright
    }

