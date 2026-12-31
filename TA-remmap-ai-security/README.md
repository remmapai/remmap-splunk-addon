RemMap AI Security Add-on for Splunk (TA-remmap-ai-security) v0.3.1
=====================================================================

Technology Add-on that ingests:

- RemMap live threat intelligence (remmap:threat_feed): HTTPS-only Python 3
  modular input polling https://remmap.com/threats.json.
- Unified SARIF 2.1.0 findings (remmap:sarif): normalizes SARIF 2.1.0 reports
  from RemMap scanners and NVIDIA SkillSpector into CIM-mapped JSON events.

Includes a SimpleXML dashboard (remmap_ai_security) and a high-severity saved
alert search (disabled by default).
Version 0.2.0 adds Zeek AI and network security sourcetypes,
correlation searches (disabled by default), and a second dashboard
(remmap_zeek_ai_security).

Requirements
------------
Splunk Enterprise or Splunk Cloud Platform, Python 3.

Installation
------------
1. In Splunk Web, go to Apps > Manage Apps > Install app from file.
2. Upload TA-remmap-ai-security-0.3.1.spl and restart Splunk if prompted.
3. Enable the remmap_threat_feed modular input under Settings > Data inputs,
   or send SARIF events through bin/remmap_sarif_ingest.py to Splunk HEC.

Changes in 0.3.1
----------------
- Added detections for MCP protocol migration findings, external transmission
  of environment values, and ARTEX step-marked resources.
  New correlation searches are disabled by default.

Changes in 0.3.0
----------------
- Added detections for MCP and AI agent activity, unsafe agent checkpoints,
  disabled tool approval, model serving risks, and ARTEX traffic.
  New correlation searches are disabled by default.

Changes in 0.2.0
----------------
- Added sourcetypes remmap:zeek:ai_protocol, remmap:zeek:llm_egress, and
  remmap:zeek:notice with CIM field aliases for RemMap Zeek AI Security JSON logs.
- Added 12 correlation searches for RemMap Zeek notices and cloud IAM /
  Kubernetes privilege grants. All are disabled by default.
- Added the remmap_zeek_ai_security SimpleXML dashboard and navigation entry.

Changes in 0.1.2
----------------
- Set python.required = 3.13 on the remmap_threat_feed modular input.
- Added the [id] stanza (name, version) to default/app.conf.
- Granted sc_admin write access alongside admin in metadata/default.meta.

Changes in 0.1.1
----------------
- Enabled Splunkbase update checks (check_for_updates = 1).
- Added app icons (static/appIcon*.png).
- Set the add-on to hidden in the app list (is_visible = 0).

Changes on 2026-12-31
---------------------
- Added four ARTEX searches for assessment, browser, and Docker-related
  User-Agents, including Docker API ports. Now 27 correlation searches.
- Added a high-severity saved search for ARTEX, AntiFox, and ScopeWeaver
  HTTP User-Agents (disabled by default). Now 16 correlation searches.

Support and license
-------------------
Maintainer: RemMap <contact@remmap.com>
Homepage: https://remmap.com/tools
Source: https://github.com/remmapai/remmap-splunk-addon
License: MIT
