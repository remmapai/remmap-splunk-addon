"""Validation for RemMap Zeek sourcetypes, correlation searches, and the Zeek AI security dashboard (v0.2.0)."""

from __future__ import annotations

import configparser
import json
import re
import unittest
import xml.etree.ElementTree as ET
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
APP_DIR = ROOT / "TA-remmap-ai-security"
DEFAULT = APP_DIR / "default"

NOTICE_NAMES = {
    "RemMap::MCP_Launch_Credentials",
    "RemMap::MCP_Remote_Browser_Control",
    "RemMap::MCP_Lethal_Trifecta",
    "RemMap::A2A_Email_Agent_Risk",
    "RemMap::A2A_Unverified_Agent_Identity",
    "RemMap::A2A_Review_Subagent_Privileges",
    "RemMap::MCP_Risky_Tool_Invocation",
    "RemMap::MCP_Unencrypted_HTTP",
    "RemMap::MCP_External_Endpoint",
    "RemMap::A2A_External_Discovery",
    "RemMap::A2A_Unencrypted_Task",
    "RemMap::Shadow_AI_Burst_Egress",
    "RemMap::DNS_High_Entropy_Label",
    "RemMap::DNS_TXT_Tunnel_Burst",
    "RemMap::DNS_Subdomain_Cardinality_Spike",
    "RemMap::DNS_Unauthorized_DoH",
    "RemMap::Net_Telnet_Management",
    "RemMap::Net_Plaintext_SNMP",
    "RemMap::Net_Unexpected_BGP_Peer",
    "RemMap::Cloud_IMDSv1_Credential_Access",
    "RemMap::Cred_Plaintext_API_Key_HTTP",
    "RemMap::AOF_Tool_Family_Burst",
    "RemMap::AOF_AI_Platform_Exploit_Probe",
    "RemMap::AOF_Framework_Artifact",
}
ZEEK_SOURCETYPES = ("remmap:zeek:ai_protocol", "remmap:zeek:llm_egress", "remmap:zeek:notice")
BANNED_PUBLIC_TERMS = re.compile(r"\b(lane[ -]?[12]|chief of staff|grokbuilds|badlands|internal phase)\b", re.IGNORECASE)
STANZA_RE = re.compile(r"^\[(.+)\]\s*$")


def read_conf(path: Path) -> configparser.ConfigParser:
    cp = configparser.ConfigParser(interpolation=None, strict=True, delimiters=("=",))
    cp.optionxform = str  # type: ignore[assignment]
    cp.read(path, encoding="utf-8")
    return cp


def stanza_names(path: Path) -> list[str]:
    names = []
    for line in path.read_text(encoding="utf-8").splitlines():
        m = STANZA_RE.match(line)
        if m:
            names.append(m.group(1))
    return names


def spl_balanced(spl: str) -> bool:
    stack: list[str] = []
    in_str = False
    esc = False
    pairs = {")": "(", "]": "["}
    for ch in spl:
        if esc:
            esc = False
            continue
        if ch == "\\":
            esc = True
            continue
        if ch == '"':
            in_str = not in_str
            continue
        if in_str:
            continue
        if ch in "([":
            stack.append(ch)
        elif ch in ")]":
            if not stack or stack.pop() != pairs[ch]:
                return False
    return not stack and not in_str


class TestSplunkZeekExpansion(unittest.TestCase):
    def test_conf_files_parse_strictly_with_unique_stanzas(self) -> None:
        confs = sorted(DEFAULT.glob("*.conf"))
        self.assertGreaterEqual(len(confs), 6)
        for cf in confs:
            read_conf(cf)
            names = stanza_names(cf)
            dupes = [n for n, c in Counter(names).items() if c > 1]
            self.assertFalse(dupes, f"duplicate stanzas in {cf.name}: {dupes}")
            # Every non-comment, non-continuation line is a stanza header or key = value.
            for n, line in enumerate(cf.read_text(encoding="utf-8").splitlines(), 1):
                if not line.strip() or line.lstrip().startswith(("#", ";")) or line[0].isspace():
                    continue
                self.assertTrue(STANZA_RE.match(line) or re.match(r"^[^=\s][^=]*?=", line), f"{cf.name}:{n} invalid line: {line}")

    def test_zeek_sourcetypes_cim_aligned(self) -> None:
        props = read_conf(DEFAULT / "props.conf")
        for st in ZEEK_SOURCETYPES:
            self.assertIn(st, props.sections())
            sec = props[st]
            self.assertEqual(sec["KV_MODE"], "json")
            self.assertEqual(sec["SHOULD_LINEMERGE"], "false")
            self.assertTrue(sec["TIME_FORMAT"].startswith("%s"))
            aliases = " ".join(v for k, v in sec.items() if k.startswith("FIELDALIAS-"))
            self.assertIn("AS src_ip", aliases)
            self.assertIn("AS dest_ip", aliases)
        notice = props["remmap:zeek:notice"]
        self.assertEqual(notice["REPORT-remmap_zeek_notice_signature_id"], "remmap_zeek_notice_signature_id")
        transforms = read_conf(DEFAULT / "transforms.conf")
        self.assertIn("remmap_zeek_notice_signature_id", transforms.sections())
        rx = re.compile(transforms["remmap_zeek_notice_signature_id"]["REGEX"])
        for notice_name in NOTICE_NAMES:
            self.assertTrue(rx.match(notice_name), notice_name)
        self.assertIn("AS src", " ".join(props["remmap:zeek:ai_protocol"].values()))

    def test_correlation_searches(self) -> None:
        ss = read_conf(DEFAULT / "savedsearches.conf")
        new = [s for s in ss.sections() if s.startswith(("RemMap Zeek - ", "RemMap Cloud - ", "RemMap AOF - ", "RemMap Agent Security - "))]
        self.assertGreaterEqual(len(new), 10)
        self.assertLessEqual(len(new), 103)
        blob = ""
        for name in new:
            sec = ss[name]
            self.assertEqual(sec["disabled"], "1", f"{name} must be disabled by default")
            self.assertEqual(sec["enableSched"], "0")
            spl = sec["search"]
            blob += " " + spl
            self.assertTrue(spl.startswith("search "), f"{name} must start with 'search'")
            self.assertTrue(spl_balanced(spl), f"{name} has unbalanced SPL: {spl}")
            self.assertIn("| stats", spl)
            self.assertNotRegex(spl, r"\|\s*(delete|outputlookup|collect|sendemail|script)\b")
            annotations = json.loads(sec["action.correlationsearch.annotations"])
            if name == "RemMap Agent Security - vLLM Starts with Automatic Prefix Caching Disabled":
                self.assertEqual(annotations["mitre_attack"], [], "Optimization-only search must not claim an attack mapping")
                self.assertIn("optimization", sec["search"].lower() + sec["description"].lower())
            else:
                self.assertTrue(annotations["mitre_attack"])
            for t in annotations["mitre_attack"]:
                self.assertRegex(t, r"^T\d{4}(\.\d{3})?$")
            self.assertTrue(sec["description"].strip())
        for notice in sorted(NOTICE_NAMES):
            self.assertIn(f'note="{notice}"', blob, f"no saved search covers {notice}")
        self.assertIn('sourcetype="remmap:zeek:llm_egress"', blob)
        self.assertIn("aws:cloudtrail", blob)
        self.assertIn("cluster-admin", blob)
        self.assertEqual(ss["RemMap AI Security - High Severity SARIF Findings"]["disabled"], "1")

    def test_dashboard_simplexml(self) -> None:
        view = DEFAULT / "data/ui/views/remmap_zeek_ai_security.xml"
        root = ET.parse(view).getroot()
        self.assertEqual(root.tag, "dashboard")
        text = view.read_text(encoding="utf-8")
        self.assertNotIn("<script", text.lower())
        self.assertNotIn("<html", text.lower())
        panels = root.findall(".//panel")
        self.assertGreaterEqual(len(panels), 4)
        queries = [q.text or "" for q in root.findall(".//search/query")]
        self.assertEqual(len(queries), len(panels))
        for q in queries:
            self.assertTrue(spl_balanced(q), q)
        blob = " ".join(queries)
        for needle in (
            'sourcetype="remmap:zeek:ai_protocol"',
            'sourcetype="remmap:zeek:llm_egress"',
            "provider",
            "RemMap::DNS_High_Entropy_Label",
            "RemMap::DNS_Unauthorized_DoH",
            "RemMap::Cloud_IMDSv1_Credential_Access",
            "RemMap::Cred_Plaintext_API_Key_HTTP",
            "RemMap::Net_Unexpected_BGP_Peer",
            "aws:cloudtrail",
            "kube:audit",
            "OSPF",
        ):
            self.assertIn(needle, blob)
        nav = ET.parse(DEFAULT / "data/ui/nav/default.xml").getroot()
        self.assertIn("remmap_zeek_ai_security", [v.get("name") for v in nav.findall("view")])

    def test_eventtypes_and_tags(self) -> None:
        et = read_conf(DEFAULT / "eventtypes.conf")
        tags = read_conf(DEFAULT / "tags.conf")
        for name in ("remmap_zeek_ai_protocol", "remmap_zeek_llm_egress", "remmap_zeek_notice"):
            self.assertIn(name, et.sections())
            self.assertIn(f"eventtype={name}", tags.sections())

    def test_version_0_3_1(self) -> None:
        app = read_conf(DEFAULT / "app.conf")
        self.assertEqual(app["launcher"]["version"], "0.3.1")
        self.assertEqual(app["id"]["version"], "0.3.1")

    def test_public_hygiene(self) -> None:
        for f in list(DEFAULT.rglob("*")) + [ROOT / "README.md", APP_DIR / "README.md"]:
            if f.is_file() and f.suffix in (".conf", ".xml", ".md"):
                text = f.read_text(encoding="utf-8")
                self.assertIsNone(BANNED_PUBLIC_TERMS.search(text), f"internal term in {f.name}")


if __name__ == "__main__":
    unittest.main()
