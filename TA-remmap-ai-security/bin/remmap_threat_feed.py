#!/usr/bin/env python3
"""Splunk Modular Input for RemMap HTTPS Threat Feed (Python 3, Splunk Cloud AppInspect compliant)."""

from __future__ import annotations

import datetime as dt
import json
import ssl
import sys
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET
from typing import Any

DEFAULT_FEED_URL = "https://remmap.com/threats.json"
USER_AGENT = "TA-remmap-ai-security/0.1.1 (+https://remmap.com)"

SCHEME_XML = """<scheme>
  <title>RemMap AI Threat Feed</title>
  <description>Polls RemMap HTTPS JSON threat intelligence (/threats.json) into Splunk.</description>
  <use_external_validation>true</use_external_validation>
  <streaming_mode>simple</streaming_mode>
  <endpoint>
    <args>
      <arg name="feed_url">
        <title>Threat Feed URL</title>
        <description>HTTPS URL for the RemMap threat feed (default: https://remmap.com/threats.json).</description>
        <required_on_create>false</required_on_create>
      </arg>
    </args>
  </endpoint>
</scheme>
"""


def validate_https_url(url: str) -> str:
    parsed = urllib.parse.urlparse(url)
    if parsed.scheme.lower() != "https" or not parsed.netloc:
        raise ValueError(f"Only HTTPS feed URLs are permitted (got: {url!r})")
    return url


def fetch_threat_feed(feed_url: str = DEFAULT_FEED_URL, *, timeout: float = 15.0) -> list[dict[str, Any]]:
    validate_https_url(feed_url)
    ctx = ssl.create_default_context()
    req = urllib.request.Request(
        feed_url,
        headers={"Accept": "application/json", "User-Agent": USER_AGENT},
        method="GET",
    )
    with urllib.request.urlopen(req, timeout=timeout, context=ctx) as resp:
        payload = json.loads(resp.read().decode("utf-8"))
    items = payload.get("threats") if isinstance(payload, dict) else payload
    if not isinstance(items, list):
        return []
    now = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    out: list[dict[str, Any]] = []
    for item in items:
        if isinstance(item, dict):
            ev = dict(item)
            ev.setdefault("updated_at", now)
            ev["source_feed"] = feed_url
            out.append(ev)
    return out


def parse_splunk_config(xml_text: str) -> str:
    root = ET.fromstring(xml_text)
    for param in root.findall(".//param[@name='feed_url']"):
        if param.text and param.text.strip():
            return param.text.strip()
    return DEFAULT_FEED_URL


def main(argv: list[str] | None = None) -> int:
    args = sys.argv[1:] if argv is None else argv
    if "--scheme" in args:
        sys.stdout.write(SCHEME_XML)
        return 0
    if "--validate-arguments" in args:
        xml_in = sys.stdin.read()
        if xml_in.strip():
            url = parse_splunk_config(xml_in)
            validate_https_url(url)
        return 0

    xml_in = sys.stdin.read()
    feed_url = parse_splunk_config(xml_in) if xml_in.strip() else DEFAULT_FEED_URL
    events = fetch_threat_feed(feed_url)
    for ev in events:
        sys.stdout.write(json.dumps(ev, sort_keys=True) + "\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
