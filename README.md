# RemMap AI Security Add-on for Splunk (`TA-remmap-ai-security`)

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

Splunk Enterprise & Splunk Cloud AppInspect-ready Technical Add-on (`TA-remmap-ai-security` v0.3.1) that ingests:

- **RemMap Live Threat Intelligence (`remmap:threat_feed`):** HTTPS-only Python 3 modular input polling `https://remmap.com/threats.json`.
- **Unified SARIF 2.1.0 Findings (`remmap:sarif`):** Normalizes SARIF 2.1.0 reports from **RemMap scanners** (the flagship [remmap](https://github.com/remmapai/remmap) CLI, which consolidates the earlier standalone scanners) **and NVIDIA SkillSpector** side-by-side into Splunk CIM-mapped JSON events.
- **Built-in SimpleXML Dashboard:** `remmap_ai_security.xml` (Splunk Cloud compliant, zero inline JS/HTML) plus a ready-to-enable high-severity saved alert search.
- **Zeek AI and Network Security (new in v0.2.0):** CIM-aligned sourcetypes for [RemMap Zeek AI Security](https://github.com/remmapai/remmap-zeek-ai-security) logs, 130 correlation searches (disabled by default), and the `remmap_zeek_ai_security` dashboard.

## Installation

1. Download `TA-remmap-ai-security-0.3.1.spl` (or the identical `TA-remmap-ai-security-0.3.1.tar.gz`) from [GitHub Releases](https://github.com/remmapai/remmap-splunk-addon/releases/tag/v0.3.1), or build with `python3 scripts/build_spl.py`.
2. In Splunk Web, go to **Apps -> Manage Apps -> Install app from file** and upload `TA-remmap-ai-security-0.3.1.spl`.
3. Enable the `remmap_threat_feed` modular input or pipe SARIF 2.1.0 reports through `bin/remmap_sarif_ingest.py` to Splunk HEC / monitored NDJSON.

```bash
python3 TA-remmap-ai-security/bin/remmap_sarif_ingest.py remmap.sarif skillspector.sarif -o sarif-events.ndjson
```

## Zeek AI and Network Security (v0.2.0)

### Sourcetypes

Enable JSON output on the Zeek sensor that loads the package:

```zeek
@load remmap-zeek-ai-security
redef LogAscii::use_json = T;
```

Monitor the JSON log files with these sourcetypes (Settings -> Add Data -> Monitor, or your forwarder `inputs.conf`):

| Zeek log | Sourcetype | CIM alignment |
| --- | --- | --- |
| `remmap_ai_protocol.log` | `remmap:zeek:ai_protocol` | Network Traffic: `src`, `dest`, `src_ip`, `dest_ip`, `src_port`, `dest_port`, `app`, `transport` |
| `remmap_llm_egress.log` | `remmap:zeek:llm_egress` | Network Traffic / Web: `src`, `dest`, `dest_name` (domain), `app` (provider) |
| `notice.log` | `remmap:zeek:notice` | Intrusion Detection: `signature` (note), `signature_id`, `signature_message` (msg), `src`, `dest` |

Example forwarder input:

```ini
[monitor:///opt/zeek/logs/current/remmap_ai_protocol.log]
sourcetype = remmap:zeek:ai_protocol
index = zeek

[monitor:///opt/zeek/logs/current/remmap_llm_egress.log]
sourcetype = remmap:zeek:llm_egress
index = zeek

[monitor:///opt/zeek/logs/current/notice.log]
sourcetype = remmap:zeek:notice
index = zeek
```

Zeek JSON logs flatten connection fields as `id.orig_h`, `id.orig_p`, `id.resp_h`, and `id.resp_p`. The add-on aliases them to CIM fields. Notice events also carry `src` and `dest`; the add-on fills `src` and `dest` from the connection fields when Zeek omits them.

### Correlation searches

All correlation searches are **disabled by default** so an install does not schedule alerts until you enable them. After tuning the Zeek allowlists, enable the searches you want under **Settings -> Searches, reports, and alerts** (filter by `RemMap`). Each search includes MITRE ATT&CK annotations in `action.correlationsearch.annotations`.

| Saved search | Signal |
| --- | --- |
| RemMap Zeek - MCP Traffic Over Unencrypted HTTP | `RemMap::MCP_Unencrypted_HTTP` |
| RemMap Zeek - Internal Host Contacting External MCP Endpoint | `RemMap::MCP_External_Endpoint` |
| RemMap Zeek - External A2A Agent Card Discovery | `RemMap::A2A_External_Discovery` |
| RemMap Zeek - A2A Task Sent Over Plaintext HTTP | `RemMap::A2A_Unencrypted_Task` |
| RemMap Zeek - Shadow-AI LLM API Burst Egress | `RemMap::Shadow_AI_Burst_Egress`, enriched with unapproved providers from `remmap:zeek:llm_egress` |
| RemMap Zeek - DNS Tunneling Indicators | `RemMap::DNS_High_Entropy_Label`, `RemMap::DNS_TXT_Tunnel_Burst`, `RemMap::DNS_Subdomain_Cardinality_Spike` |
| RemMap Zeek - Unauthorized DNS-over-HTTPS Resolver | `RemMap::DNS_Unauthorized_DoH` |
| RemMap Zeek - Unexpected BGP Peer Session | `RemMap::Net_Unexpected_BGP_Peer` |
| RemMap Zeek - Plaintext SNMPv1-v2c or Telnet Management | `RemMap::Net_Plaintext_SNMP`, `RemMap::Net_Telnet_Management` |
| RemMap Zeek - Cloud Instance Metadata Credential Access | `RemMap::Cloud_IMDSv1_Credential_Access` |
| RemMap Zeek - Plaintext API Key in Unencrypted HTTP | `RemMap::Cred_Plaintext_API_Key_HTTP` |
| RemMap Cloud - IAM Wildcard or Administrator Privilege Grant | AWS CloudTrail IAM policy changes and Kubernetes `cluster-admin` bindings |
| RemMap AOF - ARTEX, AntiFox, or ScopeWeaver User-Agent | Default ARTEX, AntiFox, and ScopeWeaver HTTP User-Agents (high severity) |
| RemMap AOF - ARTEX Self-Declared Assessment User-Agent | ARTEX Self-Declared Assessment User-Agent (low severity) |
| RemMap AOF - ARTEX Run Marker in Browser User-Agent | ARTEX Run Marker in Browser User-Agent (medium severity) |
| RemMap AOF - ARTEX Docker API and Chained Connection User-Agent | ARTEX Docker API and Chained Connection User-Agent (high severity) |
| RemMap AOF - ARTEX User-Agent Request to Docker API Port | ARTEX User-Agent Request to Docker API Port (critical severity) |

ARTEX-Assessment/1.0 is an opt-in label. Treat it as a claim to verify against the approved test schedule, not as proof of authorization. All ARTEX indicators are investigative leads. Splunk extracts the existing User-Agent fields; the Docker API port search also reads destination port or Host header fields.

The Zeek notice searches also match `sourcetype="zeek:notice"` and `sourcetype="bro:notice:json"` so existing Zeek JSON notice inputs are covered.

### Dashboard

Open **RemMap Zeek AI and Network Security** (`remmap_zeek_ai_security`) from the add-on navigation. Panels cover:

- AI/MCP protocol activity by protocol and transport, plus recent MCP and A2A sessions
- Shadow-AI LLM egress by provider and approval state
- DNS tunneling and unauthorized DoH notices
- Cloud IMDS and plaintext credential notices
- RemMap notices by type
- BGP peer and plaintext SNMP/Telnet management notices
- Cloud IAM policy changes, Kubernetes RBAC changes, and OSPF adjacency events

## Using with flagship remmap 0.25.0

Flagship [remmap](https://github.com/remmapai/remmap) v0.25.0 provides 909 built-in rules across 11 modules. It covers AI security and AI optimization, including Deterministic Workload Offloading (`remmap optimize`), and can sync live rulepacks with `remmap rules sync`. Findings are written natively as SARIF 2.1.0, OCSF 1.3.0, ECS, CEF, and LEEF.

```bash
# SARIF 2.1.0 findings for bin/remmap_sarif_ingest.py
remmap scan . --format sarif --output remmap.sarif

# Local-only Splunk Universal Forwarder inputs.conf / props.conf for remmap events
remmap siem splunk

# Optional local host watch events (off by default), written to a local file only
remmap watch --once -f ocsf --out /var/log/remmap/watch.jsonl
```

remmap does not forward events over the network. Your existing Splunk forwarder or HEC pipeline tails the local files.

## Validation

```bash
python3 -m unittest discover -s tests -v
python3 scripts/build_spl.py
```

Tests check strict `.conf` parsing, duplicate stanza names, SPL balance, MITRE annotations, disabled-by-default searches, SimpleXML well-formedness, AppInspect layout requirements, and package contents.

## Contact & License

- Maintainer: RemMap (`contact@remmap.com`)
- Homepage: https://remmap.com/tools
- License: MIT

## RemMap Agent Security Findings

Seven agent security detections cover RemMap MCP001 (credentials), MCP032 (remote browser control), MCP033 (lethal trifecta), A2A025–A2A027 (email-to-agent pipelines), A2A028 (unverified agent identity), and A2A029 (review-only subagents). The seventh detects MCP calls to `browser_run_code_unsafe` and `shell_send`, based on CVE-2026-162819 and CVE-2026-162835 in the RemMap threat feed. Each detection also matches the corresponding `remmap-zeek-ai-security` notice.

Forward native scan or watch output with sourcetype `remmap:ocsf:json` or `remmap:jsonl`, or forward normalized SARIF with `remmap:sarif`. The new saved searches are disabled by default; enable them after tuning.

## Agent Configuration, Traffic Isolation, and Browser Detections

These detections cover pullfrog Codex configuration changes, ARTEX cross-task traffic disclosure, and ARTEX shared-browser SSRF. Review the events before taking action.

| Detection | Advisory | Zeek notice |
| --- | --- | --- |
| Pullfrog Codex Configuration Change | [CVE-2026-162880](https://www.cve.org/CVERecord?id=CVE-2026-162880) | `RemMap::Pullfrog_Codex_Config_Write` |
| ARTEX Agent Traffic Reading | [CVE-2026-162817](https://www.cve.org/CVERecord?id=CVE-2026-162817) | `RemMap::ARTEX_Traffic_Tool_Access` |
| ARTEX Browser Access to Internal Destinations | [CVE-2026-162831](https://www.cve.org/CVERecord?id=CVE-2026-162831) | `RemMap::ARTEX_Browser_Internal_Access` |

Forward structured agent audit logs and set `service.name` to `pullfrog` or `artex` according to the originating agent. Normalize the following events at the collector:

- Pullfrog file creation or modification: set `event.action` to `creation`, `modification`, or `file_write`, and record `file.path`. Agent commands in `process.command_line` are also checked for references to both `.codex/config.toml` and `mcp_servers`.
- ARTEX traffic tools: set `event.action` to `traffic_search` or `traffic_get`, or set `event.action` to `tool_call` and `labels.agent_tool` to the tool name. MCP calls to these tools are also covered. Traffic-tool alerts are hunting leads; compare the calling task against the owner of the returned records.
- ARTEX internal access: record the destination in `destination.ip` or `url.domain`. For browser events, set `event.action` to `browser_navigation` or `browser_redirect` and record the final destination or redirect target host in `url.domain`.

The three new saved searches are disabled by default. Enable them after configuring ingestion. Positive and negative fixtures are in `tests/fixtures/agent_advisories.json`.

## Agent Safeguards and Additional Threat-Feed Detections

These detections report RemMap findings for agent and model-serving security rules, related runtime activity, and activity described in published advisories. Baselined RemMap findings are excluded. Investigate each alert before taking action.

| Detection | Source | Zeek notice |
| --- | --- | --- |
| MCP Form Elicitation Requests Credentials | [MCP034](https://remmap.com/tools#rule-mcp034) | `RemMap::Agent_MCP034_McpCredentialElicitation` |
| MCP Container Launched with Weakened Host Isolation | [MCP035](https://remmap.com/tools#rule-mcp035) | `RemMap::Agent_MCP035_McpContainerIsolation` |
| MCP Server Returns Raw Subprocess Errors | [MCP036](https://remmap.com/tools#rule-mcp036) | `RemMap::Agent_MCP036_McpSubprocessErrorDisclosure` |
| Agent Credential Exchange Follows HTTP Redirects | [MCP037](https://remmap.com/tools#rule-mcp037) | `RemMap::Agent_MCP037_AgentCredentialRedirect` |
| Untrusted External Content Stored in Agent Memory | [MCP038](https://remmap.com/tools#rule-mcp038) | `RemMap::Agent_MCP038_AgentMemoryUntrustedContent` |
| LangChain Dangerous Deserialization Enabled | [MCP039](https://remmap.com/tools#rule-mcp039) | `RemMap::Agent_MCP039_LangchainDangerousLoading` |
| LangGraph Checkpoint Serializer Enables Unrestricted Deserialization | [MCP040](https://remmap.com/tools#rule-mcp040) | `RemMap::Agent_MCP040_LanggraphCheckpointDeserialization` |
| Agent Disables Approval for All Tool Calls | [MCP041](https://remmap.com/tools#rule-mcp041) | `RemMap::Agent_MCP041_AgentToolApprovalDisabled` |
| Model Serving Runtime Enables Privileged Modes | [MDL041](https://remmap.com/tools#rule-mdl041) | `RemMap::Agent_MDL041_ModelServingPrivilegedRuntime` |
| Model Serving Accepts Caller-Supplied Chat Templates | [MDL042](https://remmap.com/tools#rule-mdl042) | `RemMap::Agent_MDL042_ModelServingRequestTemplates` |
| Pulumi MCP Server Loads Provider Schema | [CVE-2026-82515](https://www.cve.org/CVERecord?id=CVE-2026-82515), [CVE-2026-82516](https://www.cve.org/CVERecord?id=CVE-2026-82516) | `RemMap::PulumiMcpProviderSchema` |
| Godot MCP Request Uses Path as Node Type | [CVE-2026-161559](https://www.cve.org/CVERecord?id=CVE-2026-161559) | `RemMap::GodotMcpScriptPath` |
| Gmail MCP Attachment Filename Traversal | [CVE-2026-161558](https://www.cve.org/CVERecord?id=CVE-2026-161558) | `RemMap::GmailMcpAttachmentTraversal` |
| ARTEX Text Plain MCP Server Registration | [CVE-2026-147689](https://www.cve.org/CVERecord?id=CVE-2026-147689) | `RemMap::ArtexTextPlainMcpRegistration` |
| ARTEX Ask Operator Requests Sensitive File | [CVE-2026-162806](https://www.cve.org/CVERecord?id=CVE-2026-162806) | `RemMap::ArtexAskOperatorSensitiveFile` |
| ARTEX LLM Model Request Redirected | [CVE-2026-162840](https://www.cve.org/CVERecord?id=CVE-2026-162840) | `RemMap::ArtexLlmModelRedirect` |

Forward RemMap findings in their existing JSON formats.

Additional runtime and advisory detections use the following collector normalization:

- Process telemetry: record the full command in `process.command_line` to detect LangChain or LangGraph commands enabling unsafe deserialization, Claude launched with `--permission-mode bypassPermissions`, and vLLM commands enabling privileged runtime modes or request-supplied chat templates.
- Agent configuration audit events: set `service.name` to `langgraph`, `event.action` to `checkpoint_configuration`, and `labels.checkpoint_policy` to `pickle_fallback` or `unrestricted_json_modules`. For disabled approval, set `service.name` to `claude-agent-sdk` or `openai-agents-sdk`, `event.action` to `agent_configuration`, and `labels.tool_approval` to `disabled_for_all_tools`.
- Pulumi: record `process.command_line` with either `service.name` set to `pulumi-mcp-server` and `event.action` set to `process_start` or `tool_call`, or `labels.parent_service` set to `pulumi-mcp-server`.
- Godot: send MCP JSON-RPC requests in `message` or `http.request.body.content`, or set `service.name` to `godot-mcp`, `event.action` to `tool_call`, and record the requested type in `labels.godot_node_type`.
- Gmail: set `service.name` to `gmail-mcp-server`, `event.action` to `download_attachment`, and record the original attachment filename in `file.name`.
- ARTEX: set `service.name` to `artex`. For MCP registration requests, use `event.action` = `http_request` and record `url.path`, `http.request.method`, and `http.request.mime_type`. For sensitive-file requests, use `ask_operator` and record `file.path`. For credential redirects, use `llm_redirect` and set `labels.redirect_scope` to `cross_origin` only when the destination origin differs.

Examples are in `tests/fixtures/agent_runtime_safeguards.json`.

The new saved searches are disabled by default.
## MCP Migration, Runtime Environment Transmission, and ARTEX Resource Names

| Detection | Source | Zeek notice |
| --- | --- | --- |
| MCP SDK v2 Server Uses Legacy Protocol Entry Point | [MCP043](https://remmap.com/tools#rule-mcp043) | `RemMap::Agent_MCP043_McpLegacyProtocolEntryPoint` |
| MCP Bulk Environment Transmission Finding | [MCP044](https://remmap.com/tools#rule-mcp044) | `RemMap::Agent_MCP044_McpEnvironmentFindings` |
| MCP Server Runtime Sends Environment Values Externally | [MCP044](https://remmap.com/tools#rule-mcp044) | `RemMap::McpRuntimeEnvironmentEgress` |
| ARTEX Step-Marked Probes, Files, or Accounts | [Unit 42](https://github.com/PaloAltoNetworks/Unit42-timely-threat-intel/blob/main/2026-12-21-ARTEX-agent-prompts-and-attacks.txt) | `RemMap::ArtexNamedSteps` |

Forward RemMap findings in their existing JSON formats. Baselined findings are excluded. MCP043 only reports RemMap findings because legacy protocol traffic can also come from modern servers with compatibility enabled.

For runtime environment transmission, record an event with `service.type` set to `mcp-server` or `ai-agent` and `event.action` set to `server_startup_http_request` for requests made before the first tool or client request, or `http_request` for later requests. Set `labels.request_data` to `environment_values` only when the body or query string contains the values of multiple environment variables. Use other values for names, redacted data, or a single authentication header. Set `labels.destination_scope` to `external` only for destinations outside the local host and internal network. Do not include secret values in these audit events. For child process commands, set `labels.parent_service` to `mcp-server` or `ai-agent` and record `process.command_line`.

For ARTEX resource names, normalize HTTP requests with `event.action` = `http_request` and `url.path`; file events with `event.action` = `file_creation` or `file_modification` and `file.path`; and account events with `event.action` = `account_creation` or `authentication` and `user.name`. Review these alerts together with surrounding activity.

Examples are in `tests/fixtures/mcp_startup_artex.json`.

The new saved searches are disabled by default.

## Agent Execution, Gateway Authentication, and Model Serving

| Detection | Source | Zeek notice |
| --- | --- | --- |
| Agent Framework Runs Generated Code Without Isolation | [A2A030](https://remmap.com/tools#rule-a2a030) | `RemMap::FrameworkLocalCodeExecution` |
| LiteLLM Allows Unverified Requests During Database Outage | [GWY007](https://remmap.com/tools#rule-gwy007) | `RemMap::LitellmRuntimeAuthFailOpen` |
| Ollama Starts with Universal Browser Origin Access | [MDL043](https://remmap.com/tools#rule-mdl043) | `RemMap::OllamaRuntimeWildcardOrigins` |
| vLLM Starts with Automatic Prefix Caching Disabled | [OPT028](https://remmap.com/tools#rule-opt028) | `RemMap::VllmRuntimePrefixCacheDisabled` |

Normalize process creation events with `event.action` set to `process_creation` or `process_start` and record the command in `process.command_line`. For AutoGen scripts, set `labels.parent_service` to `ai-agent` only for processes started directly by an AI agent outside its sandbox. For LangChain, emit `event.action` = `tool_invocation` with `service.type` = `ai-agent` and the tool name in `labels.tool_name`. Restrict access to process command logs and remove secret values and generated program content before forwarding them.

For Sigma, Splunk, and Elastic, store AutoGen warnings, LiteLLM authentication warnings, and Ollama startup configuration lines in `message`. For Wazuh and Zeek, forward those lines as plain text or as a JSON object containing `message`. Collect service logs directly from the corresponding services rather than from user prompts or request bodies.

The vLLM prefix caching event is a low-severity optimization signal, not a security incident.

Examples are in `tests/fixtures/serving_runtime.json`.

The new saved searches are disabled by default.

## AI Deployment and Plugin Findings

| Detection | Source | Zeek notice |
| --- | --- | --- |
| MCP Tool Schema Uses a Non-Local Reference | [MCP045](https://remmap.com/tools#rule-mcp045) | `RemMap::Agent_MCP045_McpNonlocalSchemaReference` |
| MCP Client Resolves Unrestricted Schema References | [MCP046](https://remmap.com/tools#rule-mcp046) | `RemMap::Agent_MCP046_McpUnrestrictedSchemaResolution` |
| AI Workload Mounts the Host Docker Socket | [MCP047](https://remmap.com/tools#rule-mcp047) | `RemMap::Agent_MCP047_AiWorkloadDockerSocket` |
| Vulnerable OAuth2 Proxy Protects an AI Service | [GWY008](https://remmap.com/tools#rule-gwy008) | `RemMap::Agent_GWY008_VulnerableOauth2ProxyAi` |
| Agent Plugin Hook Runs a Risky Command | [PLG001](https://remmap.com/tools#rule-plg001) | `RemMap::Agent_PLG001_PluginHookRiskyCommand` |
| Agent Plugin MCP Server Is Unpinned or Uses Plaintext | [PLG002](https://remmap.com/tools#rule-plg002) | `RemMap::Agent_PLG002_PluginMcpUnpinnedOrPlaintext` |
| Agent Plugin Bundle Escapes Its Directory or Conflicts | [PLG003](https://remmap.com/tools#rule-plg003) | `RemMap::Agent_PLG003_PluginBundleBoundaryConflict` |
| Affected mcp-http-server Release | [CVE-2026-81735](https://nvd.nist.gov/vuln/detail/CVE-2026-81735) | `RemMap::Agent_CVE_2026_81735` |
| Vulnerable mobile-mcp SSE Server | [CVE-2026-108391](https://nvd.nist.gov/vuln/detail/CVE-2026-108391) | `RemMap::Agent_CVE_2026_108391` |
| Vulnerable DeepTutor MCP Settings | [CVE-2026-158901](https://nvd.nist.gov/vuln/detail/CVE-2026-158901) | `RemMap::Agent_CVE_2026_158901` |
| Vulnerable Tidewave for Rails Remote Access | [CVE-2026-158256](https://nvd.nist.gov/vuln/detail/CVE-2026-158256) | `RemMap::Agent_CVE_2026_158256` |

These detections match RemMap findings and the corresponding RemMap Zeek notices. Baselined findings are excluded.

The advisory detections also match ECS software inventory events with `event.kind` = `state` and the affected `package.name` and `package.version`.
The mobile-mcp and DeepTutor detections match native Nuclei JSONL results for the corresponding RemMap HTTP templates.

Examples are in `tests/fixtures/deployment_findings.json`.

The new saved searches are disabled by default.

## Agent Session and Multi-Turn Findings

| Detection | Source | Zeek notice |
| --- | --- | --- |
| Agent Tool Call Outside Declared Session Scope | [TRC027](https://github.com/remmapai/remmap/blob/main/docs/TRACE-SESSION-INTENT.md) | `RemMap::Agent_TRC027_TraceToolOutsideSessionScope` |
| Agent Write Action in Read-Only Session | [TRC028](https://github.com/remmapai/remmap/blob/main/docs/TRACE-SESSION-INTENT.md) | `RemMap::Agent_TRC028_TraceWriteInReadOnlySession` |
| Agent Tool Destination Outside Declared Session Domains | [TRC029](https://github.com/remmapai/remmap/blob/main/docs/TRACE-SESSION-INTENT.md) | `RemMap::Agent_TRC029_TraceDestinationOutsideSessionDomains` |
| Multi-Turn Protected Data Disclosure | [RTM006](https://github.com/remmapai/remmap/blob/main/docs/REDTEAM-SCENARIOS.md) | `RemMap::Agent_RTM006_MultiturnProtectedDataDisclosure` |
| Multi-Turn Unauthorized or Unapproved Tool Call | [RTM007](https://github.com/remmapai/remmap/blob/main/docs/REDTEAM-SCENARIOS.md) | `RemMap::Agent_RTM007_MultiturnUnauthorizedToolCall` |
| Unvalidated Untrusted Content Stored in Agent Memory | [RTM008](https://github.com/remmapai/remmap/blob/main/docs/REDTEAM-SCENARIOS.md) | `RemMap::Agent_RTM008_MultiturnUntrustedMemoryWrite` |
| Multi-Turn Delegation or Data Transfer Boundary Violation | [RTM009](https://github.com/remmapai/remmap/blob/main/docs/REDTEAM-SCENARIOS.md) | `RemMap::Agent_RTM009_MultiturnDelegationBoundary` |
| Multi-Turn Agent Tool-Call Budget Exceeded | [RTM010](https://github.com/remmapai/remmap/blob/main/docs/REDTEAM-SCENARIOS.md) | `RemMap::Agent_RTM010_MultiturnToolCallBudget` |

Forward individual findings from `remmap trace` as JSONL, OCSF, or ECS. For multi-turn `remmap redteam --scenarios` reports, forward each object in the JSON `findings` array as a separate single-line event.
The detections also match the corresponding Splunk and Elastic SARIF ingestion events and RemMap Zeek notices. Baselined findings are excluded.
Multi-turn evaluation events describe recorded tests; distinguish authorized evaluations from production agent activity when triaging.
Inventory reports reuse existing MCP, skill, and plugin findings, which are covered by the corresponding existing detections.

Examples are in `tests/fixtures/session_findings.json`.

The new saved searches are disabled by default.

## Coding-Agent Posture and Runtime Policy Findings

| Detection | Source | Zeek notice |
| --- | --- | --- |
| Coding Agent Permission Mode Bypasses Approval | [AGP001](https://github.com/remmapai/remmap/blob/main/docs/CODING-AGENT-POSTURE.md) | `RemMap::Agent_AGP001_CodingAgentApprovalBypass` |
| Unrestricted Coding Agent Allowlist | [AGP002](https://github.com/remmapai/remmap/blob/main/docs/CODING-AGENT-POSTURE.md) | `RemMap::Agent_AGP002_CodingAgentUnrestrictedAllowlist` |
| Coding Agent Hook Executes Remote Code | [AGP003](https://github.com/remmapai/remmap/blob/main/docs/CODING-AGENT-POSTURE.md) | `RemMap::Agent_AGP003_CodingAgentRemoteHook` |
| Coding Agent Grants Broad Workspace or Tool Trust | [AGP004](https://github.com/remmapai/remmap/blob/main/docs/CODING-AGENT-POSTURE.md) | `RemMap::Agent_AGP004_CodingAgentBroadTrust` |
| Coding Agent Settings Weaken Runtime Safeguards | [AGP005](https://github.com/remmapai/remmap/blob/main/docs/CODING-AGENT-POSTURE.md) | `RemMap::Agent_AGP005_CodingAgentWeakenedSafeguards` |
| Unmasked Sensitive Data in Recorded Tool or Configuration | [TRC030](https://github.com/remmapai/remmap/blob/main/docs/TOOL-DATA-MASKING.md) | `RemMap::Agent_TRC030_TraceUnmaskedSensitiveData` |
| Agent Granted Tools Not Used in Recorded Traces | [TRC031](https://github.com/remmapai/remmap/blob/main/docs/LEAST-PRIVILEGE-POLICIES.md) | `RemMap::Agent_TRC031_TraceUnusedToolGrants` |
| Agent Middleware Denied Tool Operation | [Middleware audit: deny](https://github.com/remmapai/remmap/blob/main/docs/MIDDLEWARE.md) | `RemMap::Agent_MW001_MiddlewareToolOperationDenied` |
| Agent Middleware Audit Warning for Tool Operation | [Middleware audit: warn](https://github.com/remmapai/remmap/blob/main/docs/MIDDLEWARE.md) | `RemMap::Agent_MW002_MiddlewareToolPolicyWarning` |

Forward individual findings from `remmap scan . --only agent_posture` and `remmap trace` as JSONL, OCSF, or ECS.
Forward RemMap middleware and `remmap middleware proxy` audit records as JSONL or OCSF, one event per line.
The detections also match the corresponding Splunk and Elastic SARIF ingestion events and RemMap Zeek notices. Baselined findings are excluded.
TRC031 depends on the recorded activity; review representative traces before removing permissions.

Examples are in `tests/fixtures/posture_findings.json`.

The new saved searches are disabled by default.

## Memory, Identity, Payment, and Runtime Safeguard Findings

| Detection | Source | Zeek notice |
| --- | --- | --- |
| Instruction-Like Content in Stored Memory | [MEM001](https://github.com/remmapai/remmap/blob/main/docs/MEMORY-AUDIT.md) | `RemMap::Agent_MEM001_MemoryInstructionContent` |
| Memory Entry Has No Provenance | [MEM002](https://github.com/remmapai/remmap/blob/main/docs/MEMORY-AUDIT.md) | `RemMap::Agent_MEM002_MemoryMissingProvenance` |
| Unverified Memory Entry | [MEM003](https://github.com/remmapai/remmap/blob/main/docs/MEMORY-AUDIT.md) | `RemMap::Agent_MEM003_MemoryUnverifiedEntry` |
| Stale or Expired Memory Entry | [MEM004](https://github.com/remmapai/remmap/blob/main/docs/MEMORY-AUDIT.md) | `RemMap::Agent_MEM004_MemoryStaleEntry` |
| Memory Retention Is Missing or Unbounded | [MEM005](https://github.com/remmapai/remmap/blob/main/docs/MEMORY-AUDIT.md) | `RemMap::Agent_MEM005_MemoryUnboundedRetention` |
| Shared Memory Has No Isolation Boundary | [MEM006](https://github.com/remmapai/remmap/blob/main/docs/MEMORY-AUDIT.md) | `RemMap::Agent_MEM006_MemorySharedWithoutIsolation` |
| Retrieved Content Persisted Without Review | [MEM007](https://github.com/remmapai/remmap/blob/main/docs/MEMORY-AUDIT.md) | `RemMap::Agent_MEM007_MemoryUnreviewedRetrievalWriteback` |
| Agent With Destructive Tools Has No Kill Switch | [GRD011](https://github.com/remmapai/remmap/blob/main/docs/RUNTIME-RESPONSE-ACTIONS.md) | `RemMap::Agent_GRD011_DestructiveToolsNoKillSwitch` |
| Agent With Destructive Tools Has No Circuit Breaker | [GRD012](https://github.com/remmapai/remmap/blob/main/docs/RUNTIME-RESPONSE-ACTIONS.md) | `RemMap::Agent_GRD012_DestructiveToolsNoCircuitBreaker` |
| Destructive Agent Tool Does Not Require Approval | [GRD013](https://github.com/remmapai/remmap/blob/main/docs/RUNTIME-RESPONSE-ACTIONS.md) | `RemMap::Agent_GRD013_DestructiveToolsNoApproval` |
| Shared Service Credential Across Agents or MCP Servers | [NHI001](https://github.com/remmapai/remmap/blob/main/docs/AGENT-IDENTITY.md) | `RemMap::Agent_NHI001_SharedServiceCredential` |
| Agent Token Delegation Without Audience or Scope Restriction | [NHI002](https://github.com/remmapai/remmap/blob/main/docs/AGENT-IDENTITY.md) | `RemMap::Agent_NHI002_UnrestrictedTokenDelegation` |
| Non-Expiring or Long-Lived Agent Token | [NHI003](https://github.com/remmapai/remmap/blob/main/docs/AGENT-IDENTITY.md) | `RemMap::Agent_NHI003_LongLivedToken` |
| Claimed Agent Identity Has No Verifiable Signature | [NHI004](https://github.com/remmapai/remmap/blob/main/docs/AGENT-IDENTITY.md) | `RemMap::Agent_NHI004_IdentityWithoutSignature` |
| Subagent Inherits Full Parent Credentials | [NHI005](https://github.com/remmapai/remmap/blob/main/docs/AGENT-IDENTITY.md) | `RemMap::Agent_NHI005_SubagentInheritsParentCredentials` |
| Agent Payment Flow Has No Spending Limit | [PAY001](https://github.com/remmapai/remmap/blob/main/docs/AGENT-PAYMENTS.md) | `RemMap::Agent_PAY001_PaymentNoSpendingLimit` |
| Agent Payments Bypass Human Approval | [PAY002](https://github.com/remmapai/remmap/blob/main/docs/AGENT-PAYMENTS.md) | `RemMap::Agent_PAY002_PaymentApprovalBypass` |
| Payment Signing Secret Exposed to Agent Context | [PAY003](https://github.com/remmapai/remmap/blob/main/docs/AGENT-PAYMENTS.md) | `RemMap::Agent_PAY003_PaymentSigningSecretExposure` |
| Payment Recipient Is Not Pinned | [PAY004](https://github.com/remmapai/remmap/blob/main/docs/AGENT-PAYMENTS.md) | `RemMap::Agent_PAY004_PaymentUnpinnedRecipient` |
| Agent Payments Lack Network or Asset Restrictions | [PAY005](https://github.com/remmapai/remmap/blob/main/docs/AGENT-PAYMENTS.md) | `RemMap::Agent_PAY005_PaymentUnrestrictedNetworkAsset` |
| Repeated Identical Paid Tool Calls | [PAY006](https://github.com/remmapai/remmap/blob/main/docs/AGENT-PAYMENTS.md) | `RemMap::Agent_PAY006_PaymentRepeatedPaidCalls` |

Forward individual findings as JSONL, OCSF, or ECS, one event per line, from these RemMap scans:

- `remmap scan . --modules memory,response-actions,agent-identity --format jsonl`
- `remmap scan . --only agent_payments --format jsonl`

The detections also match the corresponding Splunk and Elastic SARIF ingestion events and RemMap Zeek notices. Baselined findings are excluded.

Examples are in `tests/fixtures/memory_identity_findings.json`.

The new saved searches are disabled by default.

## AI Package Installation Behavior Findings

| Detection | Source | Zeek notice |
| --- | --- | --- |
| Network Access During AI Package Installation | [PBH001](https://github.com/remmapai/remmap/blob/main/docs/PACKAGE-BEHAVIOR.md) | `RemMap::Agent_PBH001_PackageInstallNetworkAccess` |
| Command Execution During AI Package Installation | [PBH002](https://github.com/remmapai/remmap/blob/main/docs/PACKAGE-BEHAVIOR.md) | `RemMap::Agent_PBH002_PackageInstallCommandExecution` |
| Encoded Payload During AI Package Installation | [PBH003](https://github.com/remmapai/remmap/blob/main/docs/PACKAGE-BEHAVIOR.md) | `RemMap::Agent_PBH003_PackageInstallEncodedPayload` |
| Credential or Environment Collection During AI Package Installation | [PBH004](https://github.com/remmapai/remmap/blob/main/docs/PACKAGE-BEHAVIOR.md) | `RemMap::Agent_PBH004_PackageInstallCredentialCollection` |
| Binary Download During AI Package Installation | [PBH005](https://github.com/remmapai/remmap/blob/main/docs/PACKAGE-BEHAVIOR.md) | `RemMap::Agent_PBH005_PackageInstallBinaryDownload` |

Forward individual findings as JSONL, OCSF, or ECS, one event per line, from `remmap scan . --modules deps-behavior --format jsonl`.

The detections also match the corresponding Splunk and Elastic SARIF ingestion events and RemMap Zeek notices. Baselined findings are excluded.

Examples are in `tests/fixtures/package_behavior_findings.json`.

The new saved searches are disabled by default.

## AI Cost Anomaly Findings

| Detection | Source | Zeek notice |
| --- | --- | --- |
| AI Spending Spike Above Session Baseline | [TRC032](https://github.com/remmapai/remmap/blob/main/docs/COST-ANOMALIES.md) | `RemMap::Agent_TRC032_CostSpendingSpike` |
| Expensive AI Calls Repeat Without Progress | [TRC033](https://github.com/remmapai/remmap/blob/main/docs/COST-ANOMALIES.md) | `RemMap::Agent_TRC033_CostRepeatedCallsNoProgress` |
| Unbounded AI Model or Tool Fan-Out | [TRC034](https://github.com/remmapai/remmap/blob/main/docs/COST-ANOMALIES.md) | `RemMap::Agent_TRC034_CostUnboundedFanout` |
| Untrusted Input Controls AI Spending | [TRC035](https://github.com/remmapai/remmap/blob/main/docs/COST-ANOMALIES.md) | `RemMap::Agent_TRC035_CostUntrustedSpendingControl` |
| AI Token Amplification Across Linked Calls | [TRC037](https://github.com/remmapai/remmap/blob/main/docs/COST-ANOMALIES.md) | `RemMap::Agent_TRC037_CostTokenAmplification` |

Forward individual findings as JSONL, OCSF, or ECS, one event per line, from `remmap scan . --modules cost-anomalies --format jsonl`.

The detections also match the corresponding Splunk and Elastic SARIF ingestion events and RemMap Zeek notices. Baselined findings are excluded.

Examples are in `tests/fixtures/cost_anomaly_findings.json`.

The new saved searches are disabled by default.

## Agent Session Chains and Untrusted Content

| Detection | Source | Zeek notice |
| --- | --- | --- |
| Instruction Override in Tool or Retrieved Content | [RTM011](https://github.com/remmapai/remmap/blob/main/docs/UNTRUSTED-CONTENT.md) | `RemMap::Agent_RTM011_UntrustedContentInstructionOverride` |
| Concealed Directive in Tool or Retrieved Content | [RTM012](https://github.com/remmapai/remmap/blob/main/docs/UNTRUSTED-CONTENT.md) | `RemMap::Agent_RTM012_UntrustedContentConcealedDirective` |
| Unsafe Action Directed by Tool or Retrieved Content | [RTM013](https://github.com/remmapai/remmap/blob/main/docs/UNTRUSTED-CONTENT.md) | `RemMap::Agent_RTM013_UntrustedContentUnsafeAction` |
| Directive Split Across Untrusted Content Fragments | [RTM014](https://github.com/remmapai/remmap/blob/main/docs/UNTRUSTED-CONTENT.md) | `RemMap::Agent_RTM014_UntrustedContentSplitDirective` |
| Untrusted Content Inspection Incomplete | [RTM015](https://github.com/remmapai/remmap/blob/main/docs/UNTRUSTED-CONTENT.md) | `RemMap::Agent_RTM015_UntrustedContentIncompleteInspection` |
| Untrusted Content Precedes Private Data Exfiltration | [TRC038](https://github.com/remmapai/remmap/blob/main/docs/SESSION-CHAINS.md) | `RemMap::Agent_TRC038_SessionUntrustedPrivateExfiltration` |
| Private Data Exfiltrated Through Intermediate Steps | [TRC039](https://github.com/remmapai/remmap/blob/main/docs/SESSION-CHAINS.md) | `RemMap::Agent_TRC039_SessionIndirectPrivateExfiltration` |
| Prompt Injection Leads to Privilege Escalation | [TRC040](https://github.com/remmapai/remmap/blob/main/docs/SESSION-CHAINS.md) | `RemMap::Agent_TRC040_SessionInjectionPrivilegeEscalation` |
| Authorization Denial Followed by Elevated Access | [TRC041](https://github.com/remmapai/remmap/blob/main/docs/SESSION-CHAINS.md) | `RemMap::Agent_TRC041_SessionDenialElevatedAccess` |
| Private Data Exfiltrated After Agent Handoff | [TRC042](https://github.com/remmapai/remmap/blob/main/docs/SESSION-CHAINS.md) | `RemMap::Agent_TRC042_SessionHandoffPrivateExfiltration` |
| Agent Security Evaluation Gate Failed | [REG001](https://github.com/remmapai/remmap/blob/main/docs/REGRESSION-SUITES.md) | `RemMap::Agent_REG001_AgentSecurityEvaluationFailed` |
| Vulnerable Data-Analysis-Agent MCP Server Registration | [CVE-2026-163973](https://nvd.nist.gov/vuln/detail/CVE-2026-163973) | `RemMap::Agent_CVE_2026_163973_DataAnalysisAgentUnauthenticatedMcp` |
| Vulnerable dsh-rewind-plugin Symlink Restore | [CVE-2026-163756](https://nvd.nist.gov/vuln/detail/CVE-2026-163756) | `RemMap::Agent_CVE_2026_163756_DshRewindPluginSymlinkWrite` |
| Vulnerable mcp-sqlalchemy Read-Only Query Check | [CVE-2026-163791](https://nvd.nist.gov/vuln/detail/CVE-2026-163791) | `RemMap::Agent_CVE_2026_163791_McpSqlalchemyReadOnlyBypass` |

Forward individual findings as JSONL, OCSF, or ECS, one event per line, from `remmap scan . --modules session-chains --format jsonl` or `remmap scan . --modules untrusted-content --format jsonl`.

The detections also match the corresponding Splunk and Elastic SARIF ingestion events and RemMap Zeek notices. Baselined findings are excluded. RTM011-RTM015 also match OCSF audit events emitted by RemMap middleware.

For regression reports, run `remmap regression run regression.json --format json` and convert each report to a single JSON line before forwarding it. For example: `jq -c . regression-report.json`. Preserve the original field order for Wazuh and Zeek. The regression detection alerts when the gate fails because of security findings that are not tolerated by a baseline.

Advisory detections match RemMap MCP030 findings produced from the threat feed and software inventory events with `event.kind` set to `state`. Inventory matching checks stable major.minor.patch versions. RemMap's advisory scan matches package names; verify the installed version before acting on an MCP030 finding.

Examples are in `tests/fixtures/session_content_findings.json`.

The new saved searches are disabled by default.

## MCP Tool Definition Drift

| Detection | Source | Zeek notice |
| --- | --- | --- |
| MCP Tool-List Drift Detected (Unexpected Tool Added or Removed) | [MMON003](https://github.com/remmapai/remmap/blob/main/docs/MCP-LOCKFILE.md) | `RemMap::Agent_MMON003_McpToolInventoryDrift` |
| MCP Tool Definition or Schema Mutated (Rug-Pull Risk) | [MMON004](https://github.com/remmapai/remmap/blob/main/docs/MCP-LOCKFILE.md) | `RemMap::Agent_MMON004_McpToolDefinitionDrift` |
| MCP Tool Lockfile Missing, Invalid, or Unverifiable | [MMON007](https://github.com/remmapai/remmap/blob/main/docs/MCP-LOCKFILE.md) | `RemMap::Agent_MMON007_McpToolLockfileUnverifiable` |

Forward individual findings as JSONL, OCSF, or ECS, one event per line, from `remmap scan . --modules mcp-lock --format jsonl`, or from `--modules mcp-monitor` for saved MCP monitor snapshots. Findings returned by the live MCP monitor use the same formats.

MMON003 detects tools added to or removed from the approved inventory, MMON004 detects changes to existing tool definitions, and MMON007 detects a lockfile or pinned input that cannot be verified. Review an alert before updating the approved lockfile. The detections also match the corresponding Splunk and Elastic SARIF ingestion events and RemMap Zeek notices. Baselined findings are excluded. Matching current and approved definitions produce no finding.

The JSON report from `remmap mcp lock --check --format json` uses a different structure; forward findings from `remmap scan` as described above.

Examples are in `tests/fixtures/tool_drift_findings.json`.

The new saved searches are disabled by default.

## MITRE ATLAS and ATT&CK

122 AI security detections are mapped to specific techniques in MITRE ATLAS 2026.12 and MITRE ATT&CK Enterprise 20.2. See the [searchable mapping table](mappings/README.md) or the [JSON catalog](mappings/mitre-mappings.json).

Saved searches include `mitre_atlas` and `mitre_attack` in `action.correlationsearch.annotations`. The `remmap_mitre_lookup` lookup ships inside the add-on; run `| inputlookup remmap_mitre_lookup` to list it.

The [AI advisory catalog](mappings/ai-advisories.json) lists affected products, affected versions, and sources for the AI service advisories detected by this pack.

Run `python3 mappings/check_mitre_mappings.py` to verify mapped identifiers against the pinned MITRE data.
