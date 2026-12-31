"""Positive and negative checks for additional ARTEX saved searches."""

import re
import unittest

from test_zeek_expansion import DEFAULT, read_conf, spl_balanced

CASES = {'assessment': {'name': 'RemMap AOF - ARTEX Self-Declared Assessment User-Agent', 'severity': '2', 'refs': ['https://threatlandscape.io/blog/artex-v0-7-3-replayable-proof-decoy-detection-defender-guide', 'https://reliaquest.com/threat-research/threat-report/why-ai-pen-testing-tool-artex-leaves-a-huntable-naming-pattern/', 'https://github.com/BaaRai/ARTEX/releases/tag/v0.7.3'], 'positive': ['ARTEX-Assessment/1.0', 'artex-assessment/1.0 (engagement=FS-17)'], 'negative': ['Mozilla/5.0', 'ARTEX-Assessment/2.0', 'ARTEX-Assessment/1x0', 'artex-detector', '']}, 'browser': {'name': 'RemMap AOF - ARTEX Run Marker in Browser User-Agent', 'severity': '3', 'refs': ['https://jamesbrine.com.au/intel/artex/', 'https://github.com/BaaRai/ARTEX/releases/tag/v0.7.3'], 'positive': ['Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/131.0 Safari/537.36 artex-i8900', 'Mozilla/5.0 (compatible; ARTEX-I42)'], 'negative': ['Mozilla/5.0 (Windows NT 10.0; Win64; x64)', 'Mozilla/5.0 artex-index', 'Mozilla/5.0 artex-i', 'Mozilla/5.0 myartex-i12', 'Mozilla/5.0 artex-i12abc', 'curl/8.5.0 artex-i8900', 'Mozilla/5.0 artex-detector', '']}, 'docker': {'name': 'RemMap AOF - ARTEX Docker API and Chained Connection User-Agent', 'severity': '4', 'refs': ['https://jamesbrine.com.au/intel/artex/', 'https://github.com/BaaRai/ARTEX/releases/tag/v0.7.3'], 'positive': ['artex-fc-http/1.0', 'ARTEX-CHAIN-DIAL/1.0'], 'negative': ['Docker-Client/27.0 (linux)', 'artex-fc-http/2.0', 'artex-chain-dial/1x0', 'artex-fc-http/1.01', 'Mozilla/5.0', '']}, 'ports': {'name': 'RemMap AOF - ARTEX User-Agent Request to Docker API Port', 'severity': '5', 'refs': ['https://jamesbrine.com.au/intel/artex/', 'https://github.com/BaaRai/ARTEX/releases/tag/v0.7.3'], 'positive': ['artex-fc-http/1.0', 'ARTEX-CHAIN-DIAL/1.0'], 'negative': ['Docker-Client/27.0 (linux)', 'artex-fc-http/2.0', 'Mozilla/5.0', '']}}
FIELDS = ["http_user_agent", "user_agent", "cs-user-agent"]


class TestArtexRefresh(unittest.TestCase):
    def setUp(self):
        self.searches = read_conf(DEFAULT / "savedsearches.conf")

    def matches(self, key, event):
        search = self.searches[CASES[key]["name"]]["search"]
        stages = search.split(" | ")
        pre = stages[0][len("search ("):-1].split(" OR ")
        first = False
        for term in pre:
            m = re.fullmatch(r'(\S+?)="\*([^"]+)\*"', term)
            self.assertIsNotNone(m, term)
            field = m.group(1).strip('"')
            if m.group(2).lower() in str(event.get(field, "")).lower():
                first = True
        if not first:
            return False
        for stage in stages[1:]:
            if not stage.startswith("where "):
                break
            terms = stage[len("where "):].split(" OR ")
            found = False
            for term in terms:
                m = re.fullmatch(r"""match\('?([^',]+)'?, "([^"]+)"\)""", term)
                self.assertIsNotNone(m, term)
                field = m.group(1)
                if field in event and re.search(m.group(2), str(event[field])):
                    found = True
            if not found:
                return False
        return True

    def test_positive(self):
        for key, case in CASES.items():
            ports = [{"dest_port": 2375}, {"dest_port": "2376"}, {"id.resp_p": 2375}, {"destination.port": 2376}, {"dst_port": 2375}, {"http_host": "docker.example.org:2375"}, {"cs-host": "docker.example.org:2376"}] if key == "ports" else [{}]
            for field in FIELDS:
                for value in case["positive"]:
                    for port in ports:
                        with self.subTest(key=key, field=field, value=value, port=port):
                            self.assertTrue(self.matches(key, {field: value, **port}))

    def test_negative(self):
        for key, case in CASES.items():
            port = {"dest_port": 2375} if key == "ports" else {}
            for field in FIELDS:
                for value in case["negative"]:
                    with self.subTest(key=key, field=field, value=value):
                        self.assertFalse(self.matches(key, {field: value, **port}))
            for field in ("uri", "_raw", "message", "http_referrer"):
                for value in case["positive"]:
                    with self.subTest(key=key, unrelated=field, value=value):
                        self.assertFalse(self.matches(key, {field: value, **port}))
        for port in ({}, {"dest_port": 443}, {"dest_port": 23750}, {"src_port": 2375}, {"http_host": "docker.example.org:12375"}):
            self.assertFalse(self.matches("ports", {"user_agent": "artex-fc-http/1.0", **port}))

    def test_metadata(self):
        for key, case in CASES.items():
            with self.subTest(key=key):
                rule = self.searches[case["name"]]
                self.assertEqual(rule["alert.severity"], case["severity"])
                self.assertEqual(rule["disabled"], "1")
                self.assertEqual(rule["enableSched"], "0")
                self.assertTrue(spl_balanced(rule["search"]))
                self.assertIn("False positives:", rule["description"])
                for ref in case["refs"]:
                    self.assertIn(ref, rule["description"])


if __name__ == "__main__":
    unittest.main()
