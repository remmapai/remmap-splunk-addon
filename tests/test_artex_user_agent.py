"""Checks for the ARTEX and fork User-Agent saved search."""

import re
import unittest

from test_zeek_expansion import DEFAULT, read_conf, spl_balanced

NAME = "RemMap AOF - ARTEX, AntiFox, or ScopeWeaver User-Agent"
FIELDS = ["http_user_agent", "user_agent", "cs-user-agent"]
INDICATORS = ["artex-enrich/1.0", "artex-agent", "artex/1.0", "artx/1.0", "antifox", "scopeweaver"]
POSITIVE = ["artex-enrich/1.0", "ARTEX-ENRICH/1.0", "Mozilla/5.0 (compatible; ARTEX-ENRICH/1.0)", "artex-agent", "ARTEX-AGENT", "Mozilla/5.0 (compatible; ARTEX-AGENT)", "artex/1.0", "ARTEX/1.0", "Mozilla/5.0 (compatible; ARTEX/1.0)", "artx/1.0", "ARTX/1.0", "Mozilla/5.0 (compatible; ARTX/1.0)", "antifox", "ANTIFOX", "Mozilla/5.0 (compatible; ANTIFOX)", "scopeweaver", "SCOPEWEAVER", "Mozilla/5.0 (compatible; SCOPEWEAVER)", "AntiFox/1.0", "ANTIFOX/1.0", "Mozilla/5.0 (compatible; aNTIfOX/1.0)", "ScopeWeaver/2.0", "SCOPEWEAVER/2.0", "Mozilla/5.0 (compatible; sCOPEwEAVER/2.0)"]
NEGATIVE = ["Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36", "curl/8.5.0", "Artex ceiling coating guide", "artex/1x0", "artx/2.0", "Go-http-client/1.1", ""]
REFERENCES = ["https://www.microsoft.com/en-us/security/blog/2026/11/25/what-defenders-need-to-know-artex-agentic-ai-framework-threat-actors-abuse/", "https://www.fortiguard.com/outbreak-alert/artex", "https://stopartex.com"]


class TestArtexUserAgent(unittest.TestCase):
    def setUp(self):
        self.rule = read_conf(DEFAULT / "savedsearches.conf")[NAME]
        self.search = self.rule["search"]
        base = self.search.split(" | where ", 1)[0]
        check = self.search.split(" | where ", 1)[1].split(" | eval ", 1)[0]
        self.assertTrue(base.startswith("search (") and base.endswith(")"))
        self.pre = []
        for term in base[len("search ("):-1].split(" OR "):
            m = re.fullmatch(r'(\S+?)="\*([^"]+)\*"', term)
            self.assertIsNotNone(m, term)
            self.pre.append((m.group(1).strip('"'), m.group(2)))
        self.checks = []
        for term in check.split(" OR "):
            m = re.fullmatch(r"""match\('?([^',]+)'?, "([^"]+)"\)""", term)
            self.assertIsNotNone(m, term)
            self.checks.append((m.group(1), m.group(2)))

    def matches(self, event):
        first = any(value.lower() in event.get(field, "").lower() for field, value in self.pre)
        second = any(
            field in event and re.search(pattern, event[field])
            for field, pattern in self.checks
        )
        return first and bool(second)

    def test_matches_indicators_case_insensitively(self):
        for field in FIELDS:
            for ua in POSITIVE:
                with self.subTest(field=field, ua=ua):
                    self.assertTrue(self.matches({field: ua}))

    def test_ignores_benign_and_non_user_agent_fields(self):
        for ua in NEGATIVE:
            for field in FIELDS:
                with self.subTest(field=field, ua=ua):
                    self.assertFalse(self.matches({field: ua}))
        for field in ("uri", "uri_path", "_raw", "message", "http_referrer"):
            for ua in INDICATORS:
                self.assertFalse(self.matches({field: ua, "http_user_agent": "Mozilla/5.0"}))

    def test_only_user_agent_fields_and_high_severity(self):
        self.assertEqual({f for f, _ in self.pre}, set(FIELDS))
        self.assertEqual([f for f, _ in self.checks], FIELDS)
        self.assertEqual(len(self.pre), len(FIELDS) * len(INDICATORS))
        self.assertEqual(self.rule["alert.severity"], "4")
        self.assertEqual(self.rule["disabled"], "1")
        self.assertTrue(spl_balanced(self.search))
        for url in REFERENCES:
            self.assertIn(url, self.rule["description"])


if __name__ == "__main__":
    unittest.main()
