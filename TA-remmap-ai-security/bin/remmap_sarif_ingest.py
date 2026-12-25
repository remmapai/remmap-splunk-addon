#!/usr/bin/env python3
"""Normalize RemMap and NVIDIA SkillSpector SARIF 2.1.0 reports into Splunk CIM JSON events."""

from __future__ import annotations

import argparse
import datetime as dt
import json
import sys
from pathlib import Path
from typing import Any

SARIF_LEVEL_MAP = {
    "error": "high",
    "warning": "medium",
    "note": "low",
    "none": "informational",
}


def detect_vendor(tool_name: str, info_uri: str) -> str:
    low = f"{tool_name} {info_uri}".lower()
    if "nvidia" in low or "skillspector" in low:
        return "NVIDIA"
    if "remmap" in low:
        return "RemMap"
    return tool_name or "unknown"


def sarif_to_splunk_events(sarif_doc: dict[str, Any], *, timestamp: str | None = None) -> list[dict[str, Any]]:
    now = timestamp or dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    events: list[dict[str, Any]] = []
    for run in sarif_doc.get("runs", []):
        if not isinstance(run, dict):
            continue
        driver = run.get("tool", {}).get("driver", {})
        tool_name = str(driver.get("name", "unknown"))
        tool_version = str(driver.get("version", ""))
        info_uri = str(driver.get("informationUri", ""))
        vendor = detect_vendor(tool_name, info_uri)
        run_props = run.get("properties") if isinstance(run.get("properties"), dict) else {}

        rule_meta: dict[str, dict[str, Any]] = {}
        for r in driver.get("rules", []) or []:
            if isinstance(r, dict) and r.get("id"):
                rule_meta[str(r["id"])] = r

        for res in run.get("results", []) or []:
            if not isinstance(res, dict):
                continue
            rule_id = str(res.get("ruleId", "UNKNOWN"))
            meta = rule_meta.get(rule_id, {})
            level = str(res.get("level") or meta.get("defaultConfiguration", {}).get("level") or "warning").lower()
            sev = SARIF_LEVEL_MAP.get(level, "medium")
            msg = str(res.get("message", {}).get("text", ""))
            file_path = ""
            start_line = 0
            locs = res.get("locations") or []
            if locs and isinstance(locs[0], dict):
                phys = locs[0].get("physicalLocation", {})
                file_path = str(phys.get("artifactLocation", {}).get("uri", ""))
                start_line = int(phys.get("region", {}).get("startLine", 0) or 0)

            ev: dict[str, Any] = {
                "timestamp": now,
                "sourcetype": "remmap:sarif",
                "scanner_vendor": vendor,
                "scanner_tool": tool_name,
                "scanner_version": tool_version,
                "rule_id": rule_id,
                "rule_name": str(meta.get("name") or meta.get("shortDescription", {}).get("text") or rule_id),
                "severity": sev,
                "sarif_level": level,
                "file_path": file_path,
                "line": start_line,
                "message": msg,
            }
            if "score" in run_props:
                ev["risk_score"] = run_props["score"]
            if "verdict" in run_props:
                ev["verdict"] = run_props["verdict"]
            events.append(ev)
    return events


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Convert RemMap and NVIDIA SkillSpector SARIF 2.1.0 to Splunk JSON events.")
    parser.add_argument("sarif_files", nargs="+", help="One or more SARIF 2.1.0 JSON files.")
    parser.add_argument("-o", "--output", default="", help="Output NDJSON file path (default: stdout).")
    args = parser.parse_args(argv)

    all_events: list[dict[str, Any]] = []
    for p in args.sarif_files:
        doc = json.loads(Path(p).read_text(encoding="utf-8"))
        all_events.extend(sarif_to_splunk_events(doc))

    lines = "".join(json.dumps(e, sort_keys=True) + "\n" for e in all_events)
    if args.output:
        Path(args.output).write_text(lines, encoding="utf-8")
    else:
        sys.stdout.write(lines)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
