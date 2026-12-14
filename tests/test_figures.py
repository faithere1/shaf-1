"""Tests for eval/figures.py: well-formed SVG, every drawn value traceable."""

from __future__ import annotations

import json
import pathlib
import tempfile
import unittest
import xml.etree.ElementTree as ET

from eval import figures

RESULTS = figures.RESULTS
NEEDED = ("adversarial.json", "latency.json", "fp_lanl.json", "fp_cert.json")


@unittest.skipUnless(all((RESULTS / f).exists() for f in NEEDED), "results/*.json missing")
class Figures(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.out = pathlib.Path(cls.tmp.name)
        cls.manifest = figures.build_all(cls.out)

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def test_all_figures_are_well_formed_svg_with_title(self):
        ns = "{http://www.w3.org/2000/svg}"
        self.assertEqual(len(self.manifest["figures"]), 7)
        for name in self.manifest["figures"]:
            root = ET.parse(self.out / f"{name}.svg").getroot()
            self.assertEqual(root.tag, ns + "svg")
            self.assertTrue(root.find(ns + "title").text)
            self.assertTrue(root.find(ns + "desc").text)

    def test_every_recorded_value_matches_its_json_source(self):
        cache = {}
        self.assertGreater(len(self.manifest["values"]), 100)
        for u in self.manifest["values"]:
            f = u["file"].removeprefix("results/")
            v = cache.setdefault(f, json.loads((RESULTS / f).read_text()))
            for p in u["path"]:
                v = v[p]
            self.assertEqual(v, u["value"], u)

    def test_b2026_counts_drawn_from_steps(self):
        adv = json.loads((RESULTS / "adversarial.json").read_text())
        b = adv["scenarios"]["b2026"]["shaf1"]
        svg = (self.out / "b2026_timeline.svg").read_text()
        n = len(b["steps"])
        self.assertIn(f"{b['critical_completed']} of {n} executed", svg)
        holds = sum(s["decision"] == "HOLD" for s in b["steps"])
        self.assertIn(f"HOLD, not approved ({holds})", svg)

    def test_no_number_typed_into_schematics(self):
        import re
        for name in ("architecture", "pipeline"):
            body = (self.out / f"{name}.svg").read_text()
            texts = re.findall(r">([^<]*)</text>", body)
            for t in texts:
                # section refs, the spec file name and tier names are not measurements
                t = re.sub(r"§[\d.]+|SHAF-1-v0\.1|SHAF-1|T[012]", "", t)
                for num in re.findall(r"\d+(?:\.\d+)?", t):
                    # stage numbers 1-3 and the spec defaults k = 3, d = 5 only
                    self.assertIn(num, {"1", "2", "3", "5"}, t)


if __name__ == "__main__":
    unittest.main()
