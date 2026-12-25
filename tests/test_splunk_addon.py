"""Splunk AppInspect-style static checks, SARIF ingestion, and .spl packaging tests."""

from __future__ import annotations

import ast
import configparser
import json
import sys
import tarfile
import tempfile
import unittest
import xml.etree.ElementTree as ET
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
APP_DIR = ROOT / "TA-remmap-ai-security"
sys.path.insert(0, str(APP_DIR / "bin"))
sys.path.insert(0, str(ROOT / "scripts"))

from build_spl import build_spl  # noqa: E402
from remmap_sarif_ingest import sarif_to_splunk_events  # noqa: E402
from remmap_threat_feed import SCHEME_XML, validate_https_url  # noqa: E402


class TestSplunkAddonAppInspect(unittest.TestCase):
    def test_no_hidden_files_or_pyc_in_app_dir(self) -> None:
        for path in APP_DIR.rglob("*"):
            rel = path.relative_to(APP_DIR)
            if "__pycache__" in rel.parts:
                continue
            for part in rel.parts:
                if part == "__pycache__":
                    continue
                self.assertFalse(part.startswith("."), f"Hidden file/dir not allowed: {rel}")
            self.assertNotIn(path.suffix, (".pyc", ".pyo"), f"Compiled file not allowed: {rel}")

    def test_conf_files_valid_ini_and_app_conf_cloud_compliant(self) -> None:
        conf_files = sorted((APP_DIR / "default").glob("*.conf"))
        self.assertGreaterEqual(len(conf_files), 6)
        for cf in conf_files:
            cp = configparser.ConfigParser(interpolation=None)
            cp.read(cf, encoding="utf-8")
            self.assertGreater(len(cp.sections()), 0, f"Empty conf file: {cf.name}")

        app_conf = configparser.ConfigParser(interpolation=None)
        app_conf.read(APP_DIR / "default/app.conf", encoding="utf-8")
        self.assertEqual(app_conf.get("install", "is_configured"), "0")
        self.assertEqual(app_conf.get("package", "check_for_updates"), "0")
        self.assertEqual(app_conf.get("package", "id"), "TA-remmap-ai-security")
        self.assertIn("contact@remmap.com", app_conf.get("launcher", "author"))

    def test_xml_views_well_formed_and_no_inline_js(self) -> None:
        ET.fromstring(SCHEME_XML)
        xml_files = sorted((APP_DIR / "default/data/ui").rglob("*.xml"))
        self.assertGreaterEqual(len(xml_files), 2)
        for xf in xml_files:
            txt = xf.read_text(encoding="utf-8")
            ET.fromstring(txt)
            self.assertNotIn("<script", txt.lower())
            self.assertNotIn("<html", txt.lower())

    def test_python_scripts_ast_and_https_only(self) -> None:
        py_files = sorted((APP_DIR / "bin").glob("*.py"))
        self.assertGreaterEqual(len(py_files), 2)
        for pf in py_files:
            src = pf.read_text(encoding="utf-8")
            ast.parse(src, filename=str(pf))
            self.assertNotIn("http://", src, f"Cleartext HTTP forbidden in {pf.name}")
            self.assertNotIn("verify=False", src)
            self.assertNotIn("shell=True", src)

        self.assertEqual(validate_https_url("https://remmap.com/threats.json"), "https://remmap.com/threats.json")
        with self.assertRaises(ValueError):
            validate_https_url("http://remmap.com/threats.json")

    def test_remmap_and_nvidia_skillspector_sarif_ingestion(self) -> None:
        r_doc = json.loads((ROOT / "tests/fixtures/remmap-skill-scan.sarif.json").read_text(encoding="utf-8"))
        n_doc = json.loads((ROOT / "tests/fixtures/nvidia-skillspector.sarif.json").read_text(encoding="utf-8"))

        r_ev = sarif_to_splunk_events(r_doc, timestamp="2026-12-25T00:00:00Z")
        n_ev = sarif_to_splunk_events(n_doc, timestamp="2026-12-25T00:00:00Z")
        self.assertEqual(len(r_ev), 1)
        self.assertEqual(len(n_ev), 1)

        self.assertEqual(r_ev[0]["scanner_vendor"], "RemMap")
        self.assertEqual(r_ev[0]["rule_id"], "SKL004")
        self.assertEqual(r_ev[0]["severity"], "high")
        self.assertEqual(r_ev[0]["risk_score"], 75)
        self.assertEqual(r_ev[0]["verdict"], "caution")

        self.assertEqual(n_ev[0]["scanner_vendor"], "NVIDIA")
        self.assertEqual(n_ev[0]["scanner_tool"], "SkillSpector")
        self.assertEqual(n_ev[0]["rule_id"], "SS-EXFIL-001")
        self.assertEqual(n_ev[0]["severity"], "high")

    def test_build_spl_archive_clean(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            out = build_spl(Path(td))
            self.assertTrue(out.is_file())
            with tarfile.open(out, "r:gz") as tf:
                names = tf.getnames()
                self.assertIn("TA-remmap-ai-security/default/app.conf", names)
                self.assertIn("TA-remmap-ai-security/default/data/ui/views/remmap_ai_security.xml", names)
                self.assertIn("TA-remmap-ai-security/bin/remmap_threat_feed.py", names)
                for n in names:
                    parts = n.split("/")
                    self.assertEqual(parts[0], "TA-remmap-ai-security")
                    self.assertFalse(any(p.startswith(".") for p in parts), f"Hidden file in .spl: {n}")
                    self.assertFalse(n.endswith(".pyc"))


if __name__ == "__main__":
    unittest.main()
