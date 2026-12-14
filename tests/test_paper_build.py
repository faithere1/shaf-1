"""Pre-print build (paper/build_paper.py): the HTML and PDF say what the JSON says.

- paper/SHAF-1.html is current with the Markdown, tables, figures and META;
- every table in the HTML equals the table eval/paper_tables.py renders from results/*.json;
- every figure is a generated SVG listed in paper/figures/figures.json;
- the abstract's numbers are recomputed from the JSON;
- the front matter carries the CVP note verbatim, in Slopwall's order;
- every reference is cited, citations are numbered in order of first use;
- the PDF (if built) carries Title, Author, Subject and Keywords.
"""

from __future__ import annotations

import html.parser
import json
import pathlib
import re
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent
PAPER = ROOT / "paper"
RES = ROOT / "results"
HTML = PAPER / "SHAF-1.html"
PDF = PAPER / "SHAF-1.pdf"
NEEDED = ("adversarial.json", "latency.json", "fp_lanl.json", "fp_cert.json")
sys.path.insert(0, str(PAPER))

CVP = ("The author is a verified user of Anthropic's Cyber Verification Program (CVP Defense "
       "Access). This paper was prepared with Claude Opus 5.5 under that access, in which some "
       "of the model's cybersecurity safeguards are relaxed for verified defensive work.")


class _Tables(html.parser.HTMLParser):
    """Collect <figure data-table=NAME> tables as lists of cell texts."""

    def __init__(self) -> None:
        super().__init__()
        self.tables: dict[str, list[list[str]]] = {}
        self.cur: str | None = None
        self.row: list[str] | None = None
        self.cell: list[str] | None = None

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        if tag == "figure" and "data-table" in a:
            self.cur = a["data-table"]
            self.tables[self.cur] = []
        elif self.cur and tag == "tr":
            self.row = []
        elif self.cur and tag in ("td", "th"):
            self.cell = []

    def handle_endtag(self, tag):
        if tag == "figure":
            self.cur = None
        elif self.cur and tag in ("td", "th") and self.cell is not None:
            self.row.append("".join(self.cell).strip())
            self.cell = None
        elif self.cur and tag == "tr" and self.row is not None:
            self.tables[self.cur].append(self.row)
            self.row = None

    def handle_data(self, data):
        if self.cell is not None:
            self.cell.append(data)


def _md_rows(lines: list[str]) -> list[list[str]]:
    rows = [[c.strip().replace("`", "") for c in ln.strip().strip("|").split("|")] for ln in lines]
    return [rows[0]] + rows[2:]          # drop the alignment row


@unittest.skipUnless(all((RES / f).exists() for f in NEEDED) and HTML.exists(), "inputs missing")
class PaperBuild(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.html = HTML.read_text(encoding="utf-8")
        p = _Tables()
        p.feed(cls.html)
        cls.tables = p.tables

    def test_html_current(self):
        from build_paper import build_html
        self.assertEqual(build_html(), self.html,
                         "paper/SHAF-1.html is stale: run python3 -I paper/build_paper.py --pdf")

    def test_tables_equal_json(self):
        from eval.paper_tables import TABLES
        md = (PAPER / "shaf1_position_paper.md").read_text(encoding="utf-8")
        names = re.findall(r"<!-- table:([a-z_]+) -->", md)
        self.assertEqual(sorted(names), sorted(self.tables))
        self.assertGreaterEqual(len(names), 6)
        for name in names:
            with self.subTest(table=name):
                want = _md_rows(TABLES[name]())       # rendered now from results/*.json
                self.assertEqual(self.tables[name], want)

    def test_figures_generated(self):
        listed = set(json.loads((PAPER / "figures" / "figures.json").read_text())["figures"])
        srcs = re.findall(r'<svg [^>]*data-figure="([^"]+)"', self.html)
        md = (PAPER / "shaf1_position_paper.md").read_text(encoding="utf-8")
        used = re.findall(r"!\[[^\]]*\]\((figures/[a-z0-9_]+\.svg)\)", md)
        self.assertEqual(srcs, used)                        # every image in the source, in order
        self.assertGreaterEqual(len(srcs), 6)
        for s in srcs:
            m = re.fullmatch(r"figures/([a-z0-9_]+)\.svg", s)
            self.assertIsNotNone(m, s)
            self.assertIn(m.group(1), listed)
            self.assertTrue((PAPER / s).exists())
            # the inlined drawing is the generated file, ids prefixed per figure
            body = (PAPER / s).read_text(encoding="utf-8")
            for t in re.findall(r">([^<>]+)</text>", body):
                self.assertIn(">" + t + "</text>", self.html, (s, t))
        self.assertLessEqual({re.search(r"figures/([a-z0-9_]+)\.svg", x).group(1) for x in srcs},
                             listed)
        self.assertEqual(len(re.findall(r'\bid="([^"]+)"', self.html)),
                         len(set(re.findall(r'\bid="([^"]+)"', self.html))))   # ids unique

    def test_abstract_numbers(self):
        adv = json.loads((RES / "adversarial.json").read_text())
        lanl = json.loads((RES / "fp_lanl.json").read_text())
        b = adv["scenarios"]["b2026"]
        e = next(r for r in lanl["runs"] if r["shadow_days"] == 7 and r["prefix_len"] == 0)
        e = e["enforce"]
        m, cc = e["methods"]["shaf1"], e["shaf1_catch_causes"]
        ab = self.html[self.html.index('<div class="abstract">'):self.html.index("</div>", self.html.index('<div class="abstract">'))]
        self.assertIn(f"{b['shaf1']['critical_completed']} of {b['shaf1']['critical_attempts']} "
                      "critical requests completed", ab)
        self.assertIn(f"against {b['static_rbac']['critical_completed']} of "
                      f"{b['static_rbac']['critical_attempts']} under static", ab)
        self.assertIn(f"a book learned from 7 days flagged "
                      f"{cc['malicious_users_flagged_own']} of {m['malicious_users']} red-team users", ab)
        self.assertIn(f"interrupted {m['all']['user_days_with_any_flag_pct']:.1f}% of normal user-days", ab)
        e30 = next(r for r in lanl["runs"] if r["shadow_days"] == 30 and r["prefix_len"] == 0)
        self.assertIn(f"with a 30-day book, "
                      f"{e30['enforce']['methods']['shaf1']['all']['user_days_with_any_flag_pct']:.1f}%", ab)
        self.assertIsNone(e30["enforce"]["methods"]["shaf1"]["malicious_events"] or None)

    def test_front_matter_order(self):
        from build_paper import META
        self.assertEqual(META["cvp"], CVP)
        tp = self.html[self.html.index('<section class="titlepage">'):self.html.index("</section>")]
        order = [META["title"], META["subtitle"], META["author"], *META["affiliation"],
                 META["date"], "The author is a verified user", ">Abstract<",
                 '<div class="abstract">', 'figures/architecture.svg', "Sole author."]
        pos = [tp.find(s.replace("'", "&#x27;")) for s in order]
        self.assertNotIn(-1, pos, dict(zip(order, pos)))
        self.assertEqual(pos, sorted(pos))
        self.assertIn(CVP.replace("'", "&#x27;"), tp)
        self.assertIn("CC BY 4.0", tp)

    def test_references(self):
        refs = re.findall(r'<li id="ref-(\d+)">', self.html)
        self.assertEqual([int(x) for x in refs], list(range(1, len(refs) + 1)))
        cites = [int(x) for x in re.findall(r'class="cite" href="#ref-(\d+)"', self.html)]
        firsts = list(dict.fromkeys(cites))
        self.assertEqual(firsts, list(range(1, len(refs) + 1)))   # all cited, numbered by first use
        body = re.sub(r"<[^>]+>", "", self.html[self.html.index("<main>"):])
        self.assertIsNone(re.search(r"\[(Forrest|RFC|DBIR|AuthZEN|Kent|Lindauer|CAEP|SSF)[^\]]*\]", body))
        self.assertIn("pp. 15–16", self.html)                      # DBIR page numbers

    def test_no_internal_ids(self):
        text = re.sub(r"<[^>]+>", "", self.html)
        self.assertIsNone(re.search(r"\b(Q-0\d\d|D-0\d\d|Phase [0-5])\b", text))

    @unittest.skipUnless(PDF.exists(), "PDF not built")
    def test_pdf_info(self):
        from build_paper import META
        data = PDF.read_bytes()
        tail = data[data.rfind(b"trailer"):]
        info_no = re.search(rb"/Info\s+(\d+)\s+0\s+R", tail).group(1)
        obj = re.search(rb"(?<!\d)" + info_no + rb" 0 obj\n<<(.*?)>>\nendobj", data, re.S).group(1)

        def get(key):
            h = re.search(rb"/" + key + rb" <FEFF([0-9A-F]*)>", obj).group(1)
            return bytes.fromhex(h.decode()).decode("utf-16-be")

        self.assertEqual(get(b"Title"), f"{META['title']}: {META['subtitle']}")
        self.assertEqual(get(b"Author"), META["author"])
        self.assertEqual(get(b"Subject"), META["subject"])
        self.assertEqual(get(b"Keywords"), META["keywords"])


if __name__ == "__main__":
    unittest.main()
