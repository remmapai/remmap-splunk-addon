# Changelog

## Unreleased - 2026-12-31

### Added

- Added detections and positive and negative fixtures for pullfrog Codex configuration changes (CVE-2026-162880), ARTEX agent traffic access (CVE-2026-162817), and ARTEX browser access to internal destinations (CVE-2026-162831).

- Added four ARTEX saved searches, disabled by default: self-declared assessment User-Agent, run markers in browser User-Agents, Docker-related User-Agents, and requests with those User-Agents to Docker API ports 2375 and 2376. Included positive and negative tests. Correlation searches: 23 → 27.

- Added detections for RemMap MCP001, MCP032, MCP033, and A2A025–A2A029, and for risky MCP tool calls described in CVE-2026-162819 and CVE-2026-162835. Added seven saved searches, disabled by default, and native OCSF/JSONL sourcetypes.
- Added a high-severity saved search, disabled by default, for ARTEX, AntiFox, and ScopeWeaver User-Agents. Correlation searches: 15 → 16. Added an ARTEX burst hint to the existing multi-tool HTTP burst search.
