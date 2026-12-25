# RemMap AI Security Add-on for Splunk (`TA-remmap-ai-security`)

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

Splunk Enterprise & Splunk Cloud AppInspect-ready Technical Add-on (`TA-remmap-ai-security` v0.1.0) that ingests:

- **RemMap Live Threat Intelligence (`remmap:threat_feed`):** HTTPS-only Python 3 modular input polling `https://remmap.com/threats.json`.
- **Unified SARIF 2.1.0 Findings (`remmap:sarif`):** Normalizes SARIF 2.1.0 reports from **RemMap scanners** (`remmap-skill-scan`, `remmap-ci-audit`, `remmap-mcp-scan`, `remmap-a2a-audit`, `remmap-k8s-iac-audit`) **and NVIDIA SkillSpector** side-by-side into Splunk CIM-mapped JSON events.
- **Built-in SimpleXML Dashboard:** `remmap_ai_security.xml` (Splunk Cloud compliant, zero inline JS/HTML) plus a ready-to-enable high-severity saved alert search.

## Installation

1. Download `TA-remmap-ai-security-0.1.0.spl` from [GitHub Releases](https://github.com/remmapai/remmap-splunk-addon/releases/tag/v0.1.0) (or build with `python3 scripts/build_spl.py`).
2. In Splunk Web, go to **Apps -> Manage Apps -> Install app from file** and upload `TA-remmap-ai-security-0.1.0.spl`.
3. Enable the `remmap_threat_feed` modular input or pipe SARIF 2.1.0 reports through `bin/remmap_sarif_ingest.py` to Splunk HEC / monitored NDJSON.

```bash
python3 TA-remmap-ai-security/bin/remmap_sarif_ingest.py remmap-skill-scan.sarif skillspector.sarif -o sarif-events.ndjson
```

## Contact & License

- Maintainer: RemMap (`contact@remmap.com`)
- Homepage: https://remmap.com/tools
- License: MIT
