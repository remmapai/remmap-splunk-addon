import ast
import json
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
CASES = json.loads((ROOT / "tests" / "fixtures" / "session_content_findings.json").read_text(encoding="utf-8"))


def evaluate_boolean(expr, atom, check):
    values = {}

    def sub(m):
        key = "v" + str(len(values))
        values[key] = bool(check(m))
        return " " + key + " "

    expr = re.sub(atom, sub, expr)
    expr = re.sub(r"\b(?:AND|and)\b", "and", expr)
    expr = re.sub(r"\b(?:OR|or)\b", "or", expr)
    expr = re.sub(r"\bNOT\b", "not", expr)
    tree = ast.parse(expr.strip(), mode="eval")

    def walk(n):
        if isinstance(n, ast.Expression):
            return walk(n.body)
        if isinstance(n, ast.BoolOp):
            vals = [walk(v) for v in n.values]
            if isinstance(n.op, ast.And):
                return all(vals)
            if isinstance(n.op, ast.Or):
                return any(vals)
        if isinstance(n, ast.Name) and n.id in values:
            return values[n.id]
        if isinstance(n, ast.UnaryOp) and isinstance(n.op, ast.Not):
            return not walk(n.operand)
        raise AssertionError("Unsupported expression: " + expr)

    return walk(tree)


def full(pattern, value):
    if isinstance(value, list):
        return any(full(pattern, item) for item in value)
    return isinstance(value, str) and re.fullmatch(pattern, value, re.DOTALL) is not None


class TestSessionContentFindings(unittest.TestCase):
    def load(self, slug, case):
        from test_zeek_expansion import DEFAULT, read_conf, spl_balanced
        rule = dict(read_conf(DEFAULT / "savedsearches.conf")["RemMap Agent Security - " + case["title"]])
        self.assertEqual(rule["disabled"], "1")
        self.assertTrue(spl_balanced(rule["search"]))
        pipeline = rule["search"].split(" | ")
        self.assertTrue(pipeline[1].startswith("where "))
        expr = pipeline[1][len("where "):]
        expr = re.sub(r'note=("(?:[^"\\]|\\.)*")', lambda m: "notice(" + m.group(1) + ")", expr)
        atom = r"""(?:match\('([^']+)',\s*("(?:[^"\\]|\\.)*")\)|notice\(("(?:[^"\\]|\\.)*")\))"""

        def evaluate(event):
            def check(m):
                if m.group(3):
                    return event.get("note") == json.loads(m.group(3))
                pattern = json.loads(m.group(2))
                assert pattern.startswith("^") and pattern.endswith("$")
                return full(pattern[1:-1], event.get(m.group(1)))
            def baseline(m):
                value = event.get(m.group(1)) is True
                return "notice(" + json.dumps("__true__" if value else "__false__") + ")"

            filtered_expr = expr.replace('mvcount(mvfilter(match(\'failed_checks\', "^(failed-cases)$")))>0', 'match(\'failed_checks\', "^(failed-cases)$")')
            filtered = re.sub(r"coalesce\('(metadata\.baselined|unmapped\.baselined)', false\(\)\)=true\(\)", baseline, filtered_expr)

            def combined(m):
                if m.group(3) in ('"__true__"', '"__false__"'):
                    return m.group(3) == '"__true__"'
                return check(m)

            return evaluate_boolean(filtered, atom, combined)
        return rule, evaluate


    def test_positive_and_negative_fixtures(self):
        self.assertEqual(len(CASES), 14)
        for slug, case in CASES.items():
            rule, evaluate = self.load(slug, case)
            self.assertTrue(case["positive"])
            self.assertTrue(case["negative"])
            metadata = json.dumps(rule) if isinstance(rule, dict) else str(rule)
            self.assertIn(case["source_id"].lower(), metadata.lower())
            for kind in ("positive", "negative"):
                for event in case[kind]:
                    with self.subTest(slug=slug, kind=kind, event=event):
                        self.assertEqual(evaluate(event), kind == "positive")
