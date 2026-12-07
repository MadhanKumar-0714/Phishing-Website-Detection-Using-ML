"""
PhishGuard AI - Central Feature Extraction Pipeline
Module: feature_extraction/feature_pipeline.py

Coordinates all feature extraction modules, enforces defensive network boundaries,
and produces a validated 81-feature DataFrame strictly compliant with the trained model.
"""

import os
import re
import json
from urllib.parse import urlparse
import requests
from bs4 import BeautifulSoup
import pandas as pd

from feature_extraction.url_features import extract_url_features
from feature_extraction.domain_features import extract_domain_features
from feature_extraction.security_features import extract_security_features, is_safe_public_destination
from feature_extraction.hyperlink_features import extract_hyperlink_features
from feature_extraction.webpage_features import extract_webpage_features


class FeaturePipeline:
    """
    Orchestrates website inspection, defensive fetching, and 81-feature vector assembly.
    """

    def __init__(self, base_dir=None):
        if base_dir is None:
            base_dir = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        self.base_dir = base_dir

        config_path = os.path.join(self.base_dir, "config", "feature_config.json")
        with open(config_path, "r", encoding="utf-8") as f:
            self.config = json.load(f)

        self.feature_names = self.config.get("features", [])
        self.expected_count = len(self.feature_names)

    @staticmethod
    def sanitize_and_validate_url(raw_url: str) -> str:
        """
        Validates URL syntax, ensures http/https scheme, and prevents SSRF attacks.
        """
        if not raw_url or not isinstance(raw_url, str):
            raise ValueError("URL must be a non-empty string.")

        url = raw_url.strip()

        # Add https scheme if omitted by user
        if not re.match(r"^https?://", url, flags=re.IGNORECASE):
            url = "https://" + url

        parsed = urlparse(url)

        if parsed.scheme.lower() not in ("http", "https"):
            raise ValueError(f"Unsupported protocol scheme: '{parsed.scheme}'. Only HTTP and HTTPS are permitted.")

        hostname = parsed.hostname
        if not hostname:
            raise ValueError("Invalid URL: Hostname could not be parsed.")

        # Reject SSRF attempts (loopback, private subnets, link-local)
        if not is_safe_public_destination(hostname):
            raise PermissionError(
                f"Security Restriction: Destination host '{hostname}' resolves to a local, private, "
                "or restricted network range. Analysis aborted (SSRF Defense)."
            )

        return url

    def extract_features_from_url(self, raw_url: str, fetch_live_page: bool = True) -> tuple[pd.DataFrame, dict]:
        """
        Extracts all 81 features for the given URL.
        Returns:
            feature_df: DataFrame with 1 row and 81 columns in exact training order.
            metadata: Dictionary containing fetch status and diagnostic messages.
        """
        validated_url = self.sanitize_and_validate_url(raw_url)
        metadata = {
            "submitted_url": raw_url,
            "validated_url": validated_url,
            "live_page_fetched": False,
            "fetch_status": "Not attempted",
            "redirects_count": 0,
            "is_external_redirect": 0
        }

        soup = None
        html_text = ""
        redirects_count = 0
        is_ext_redirect = 0

        # Defensive network fetch
        if fetch_live_page:
            headers = {
                "User-Agent": (
                    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
                    "(KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36 (PhishGuard-AI-Research-Agent/1.0)"
                ),
                "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
                "Accept-Language": "en-US,en;q=0.5"
            }

            try:
                # 3.0 second connection/read timeout, stream cap of 2.0 MB
                with requests.get(validated_url, headers=headers, timeout=3.0, stream=True, allow_redirects=True) as response:
                    redirects_count = len(response.history)
                    if redirects_count > 0:
                        initial_host = urlparse(validated_url).hostname.lower()
                        final_host = urlparse(response.url).hostname.lower()
                        if initial_host != final_host:
                            is_ext_redirect = 1

                    # Stream up to 2MB safely
                    content_chunks = []
                    bytes_read = 0
                    for chunk in response.iter_content(chunk_size=16384):
                        content_chunks.append(chunk)
                        bytes_read += len(chunk)
                        if bytes_read > 2 * 1024 * 1024:  # 2MB limit
                            break

                    raw_bytes = b"".join(content_chunks)
                    encoding = response.encoding or "utf-8"
                    html_text = raw_bytes.decode(encoding, errors="replace")
                    soup = BeautifulSoup(html_text, "html.parser")

                    metadata["live_page_fetched"] = True
                    metadata["fetch_status"] = f"HTTP {response.status_code} Success"
                    metadata["redirects_count"] = redirects_count
                    metadata["is_external_redirect"] = is_ext_redirect

            except requests.exceptions.Timeout:
                metadata["fetch_status"] = "Connection Timed Out (3.0s Limit)"
            except requests.exceptions.SSLError:
                metadata["fetch_status"] = "SSL / TLS Handshake Failed"
            except requests.exceptions.ConnectionError:
                metadata["fetch_status"] = "Host Unreachable / DNS Failure"
            except Exception as e:
                metadata["fetch_status"] = f"Fetch Incomplete: {type(e).__name__}"

        # 1. URL Lexical features
        url_dict = extract_url_features(validated_url)

        # 2. Domain features
        domain_dict = extract_domain_features(validated_url)

        # 3. Security features
        sec_dict = extract_security_features(validated_url)

        # 4. Hyperlink features
        hyperlink_dict = extract_hyperlink_features(validated_url, soup, redirects_count, is_ext_redirect)

        # 5. Webpage features
        webpage_dict = extract_webpage_features(validated_url, soup, html_text)

        # Merge all extracted feature dictionaries
        combined_features = {
            **url_dict,
            **domain_dict,
            **sec_dict,
            **hyperlink_dict,
            **webpage_dict
        }

        # Align with the 81 expected features in exact order
        row_values = {}
        for feat in self.feature_names:
            if feat in combined_features:
                row_values[feat] = combined_features[feat]
            else:
                row_values[feat] = 0.0

        feature_df = pd.DataFrame([row_values], columns=self.feature_names)
        feature_df = feature_df.apply(pd.to_numeric, errors="coerce").fillna(0.0)

        metadata["extracted_features_count"] = len(feature_df.columns)
        return feature_df, metadata

