import json
import re
import unittest
from pathlib import Path

from test_zeek_expansion import DEFAULT, read_conf, spl_balanced

DATA = json.loads((Path(__file__).parent / "fixtures" / "agent_posture.json").read_text(encoding="utf-8"))


def flatten(obj, prefix=""):
    out = {}
    for key, value in obj.items():
        name = f"{prefix}.{key}" if prefix else key
        if isinstance(value, dict):
            out.update(flatten(value, name))
        else:
            out[name] = value
    return out


class Parser:
    def __init__(self, expr, event, elastic=False):
        self.tokens = re.findall(r'"(?:[^"\\]|\\.)*"|[():]|[^\s()=:]+|=', expr)
        # Splunk separator is =; Elastic KQL separator is :.
        if not elastic:
            self.tokens = re.findall(r'"(?:[^"\\]|\\.)*"|[()=]|[^\s()=]+', expr)
        else:
            self.tokens = re.findall(r'"(?:[^"\\]|\\.)*"|[():]|[^\s():]+', expr)
        self.pos = 0
        self.fields = flatten(event)
        self.elastic = elastic

    def take(self):
        value = self.tokens[self.pos]
        self.pos += 1
        return value

    def peek(self):
        return self.tokens[self.pos] if self.pos < len(self.tokens) else None

    def compare(self, field, token):
        value = self.fields.get(field)
        if value is None:
            return False
        if isinstance(value, bool):
            value = "true" if value else "false"
        expected = token[1:-1] if token.startswith('"') else token
        pattern = ".*".join(re.escape(p) for p in expected.split("*"))
        return re.fullmatch(pattern, str(value), re.I | re.S) is not None

    def primary(self):
        token = self.take()
        if token == "(":
            result = self.either()
            assert self.take() == ")"
            return result
        field = token[1:-1] if token.startswith('"') else token
        assert self.take() == (":" if self.elastic else "=")
        token = self.take()
        if self.elastic and token == "(":
            result = self.compare(field, self.take())
            while self.peek() == "or":
                self.take()
                result = self.compare(field, self.take()) or result
            assert self.take() == ")"
            return result
        return self.compare(field, token)

    def unary(self):
        if (self.peek() or "").lower() in ("not",):
            self.take()
            return not self.unary()
        return self.primary()

    def both(self):
        result = self.unary()
        while self.peek() is not None and self.peek() != ")" and self.peek().lower() != "or":
            if self.peek().lower() == "and":
                self.take()
            right = self.unary()
            result = result and right
        return result

    def either(self):
        result = self.both()
        while (self.peek() or "").lower() == "or":
            self.take()
            right = self.both()
            result = result or right
        return result

    def run(self):
        result = self.either()
        assert self.pos == len(self.tokens), self.tokens[self.pos:]
        return result


def evaluate(search, event):
    expr = search.split(" | ", 1)[0]
    assert expr.startswith("search ")
    return Parser(expr[len("search "):], event).run()


class TestAgentPosture(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.searches = read_conf(DEFAULT / "savedsearches.conf")

    def test_all_searches_are_safe_and_disabled_by_default(self):
        for item in DATA["catalog"]:
            with self.subTest(item=item["slug"]):
                rule = self.searches[item["splunk"]]
                self.assertEqual(rule["disabled"], "1")
                self.assertEqual(rule["enableSched"], "0")
                self.assertTrue(spl_balanced(rule["search"]))
                self.assertIn("| stats", rule["search"])
                self.assertNotRegex(rule["search"], r"\|\s*(delete|outputlookup|collect|sendemail|script)\b")
                self.assertIn('note="RemMap::' + item["notice"] + '"', rule["search"])

    def test_native_findings_and_zeek_notices(self):
        for item in DATA["catalog"]:
            if not item["ids"]:
                continue
            search = self.searches[item["splunk"]]["search"]
            for rid, formats in DATA["events"].items():
                candidates = [
                    ("remmap:sarif", formats["splunk_sarif"]),
                    ("remmap:ocsf:json", formats["ocsf"]),
                    ("remmap:ocsf:json", formats["watch_ocsf"]),
                    ("remmap:ocsf:json", formats["jsonl"]),
                    ("remmap:jsonl", formats["jsonl"]),
                ]
                for sourcetype, event in candidates:
                    with self.subTest(item=item["slug"], rid=rid, sourcetype=sourcetype):
                        self.assertEqual(evaluate(search, dict(event, sourcetype=sourcetype)), rid in item["ids"])
            rid = item["ids"][0]
            formats = DATA["events"][rid]
            self.assertFalse(evaluate(search, dict(formats["jsonl"], sourcetype="remmap:jsonl", metadata={"baselined": True})))
            self.assertFalse(evaluate(search, dict(formats["splunk_sarif"], scanner_vendor="Other")))
            self.assertTrue(evaluate(search, {"sourcetype": "remmap:zeek:notice", "note": "RemMap::" + item["notice"]}))

    def test_risky_tool_call_predicates(self):
        item = next(x for x in DATA["catalog"] if not x["ids"])
        search = self.searches[item["splunk"]]["search"]
        literal = re.findall(r'match\(_raw, "((?:[^"\\]|\\.)*)"\)', search)
        self.assertEqual(len(literal), 3)
        patterns = [re.sub(r'\\(["\\])', r'\1', value) for value in literal]

        def matches(raw):
            return all(re.search(pattern, raw) for pattern in patterns)

        for tool in ("browser_run_code_unsafe", "shell_send"):
            self.assertTrue(matches(json.dumps({"jsonrpc": "2.0", "method": "tools/call", "params": {"name": tool}})))
        self.assertFalse(matches(json.dumps({"jsonrpc": "2.0", "method": "tools/call", "params": {"name": "read_file"}})))
        self.assertFalse(matches("Documentation mentions shell_send"))

    def test_native_sourcetypes_configured(self):
        props = read_conf(DEFAULT / "props.conf")
        for sourcetype in ("remmap:ocsf:json", "remmap:jsonl"):
            self.assertEqual(props[sourcetype]["KV_MODE"], "json")
