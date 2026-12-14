"""Figures for README and paper.

Stdlib only. Every number drawn comes from results/*.json at run time; the two
schematic figures (architecture, pipeline) contain no measured numbers. Output:
paper/figures/*.svg plus paper/figures/figures.json (the exact values drawn,
with their source file and JSON path, so a reader can check each one).

    python3 -I eval/figures.py
"""

from __future__ import annotations

import json
import math
import pathlib
import sys
from typing import Any, Iterable

ROOT = pathlib.Path(__file__).resolve().parent.parent
RESULTS = ROOT / "results"
OUT = ROOT / "paper" / "figures"

__all__ = ["Svg", "build_all", "main"]

# -- style ---------------------------------------------------------------------
# Restrained print style: ink and greys, one accent (navy) for SHAF-1 and the gate,
# one muted red only for "an attacker request was executed". Hanken Grotesk when the
# figure is inlined in the paper (paper/build_paper.py), system sans otherwise.
FONT = "Hanken Grotesk, Helvetica Neue, Helvetica, Arial, sans-serif"
INK, MUTED, FAINT, GRID, BG = "#1b1e22", "#5c636b", "#9aa1a8", "#e2e5e8", "#ffffff"
PANEL = "#ffffff"
ACCENT, ACCENT_TINT = "#1f3a5f", "#eef1f5"
RED = "#9b2c2c"
METHOD = {   # key -> (label, colour, marker)
    "shaf1": ("SHAF-1", ACCENT, "circle"),
    "stepup_t1": ("Step-up on every T1/T2", "#6f767e", "square"),
    "ngram_user": ("n-gram per user (n=3)", "#3a4048", "diamond"),
    "static_rbac": ("Static RBAC", "#b9bec4", "triangle"),
}
DEC = {"HOLD": ACCENT, "BURST": "#3a4048", "TERM": "#d3d7db", "EXEC": RED,
       "PASS": "#6f767e"}
CROP_TOP, CROP_BOTTOM = 64, 22     # space of the removed in-figure title and source line


def esc(s: Any) -> str:
    return (str(s).replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
            .replace('"', "&quot;"))


def tw(s: str, size: float, bold: bool = False) -> float:
    """Approximate text width (Helvetica metrics, average glyph)."""
    w = 0.0
    for ch in s:
        if ch in "il.,:;|!'ïI1()[] ":
            w += 0.28
        elif ch in "mwMW%@":
            w += 0.85
        elif ch.isupper() or ch.isdigit():
            w += 0.62
        else:
            w += 0.52
    return w * size * 1.06 * (1.06 if bold else 1.0)


class Svg:
    def __init__(self, w: int, h: int, title: str, desc: str) -> None:
        self.w, self.h = w, h
        self.parts: list[str] = []
        self.title, self.desc = title, desc

    def add(self, s: str) -> None:
        self.parts.append(s)

    def rect(self, x: float, y: float, w: float, h: float, fill: str, *, stroke: str = "none",
             sw: float = 1, rx: float = 0, extra: str = "") -> None:
        rx = 0 if rx <= 4 else 2
        self.add(f'<rect x="{x:.1f}" y="{y:.1f}" width="{w:.1f}" height="{h:.1f}" '
                 f'rx="{rx}" fill="{fill}" stroke="{stroke}" stroke-width="{sw}"{extra}/>')

    def line(self, x1: float, y1: float, x2: float, y2: float, stroke: str = GRID,
             sw: float = 1, dash: str | None = None, marker: str | None = None) -> None:
        d = f' stroke-dasharray="{dash}"' if dash else ""
        m = f' marker-end="url(#{marker})"' if marker else ""
        self.add(f'<line x1="{x1:.1f}" y1="{y1:.1f}" x2="{x2:.1f}" y2="{y2:.1f}" '
                 f'stroke="{stroke}" stroke-width="{sw}"{d}{m}/>')

    def path(self, d: str, stroke: str = INK, sw: float = 1.5, fill: str = "none",
             marker: str | None = None, dash: str | None = None) -> None:
        m = f' marker-end="url(#{marker})"' if marker else ""
        da = f' stroke-dasharray="{dash}"' if dash else ""
        self.add(f'<path d="{d}" stroke="{stroke}" stroke-width="{sw}" fill="{fill}"{m}{da}/>')

    def text(self, x: float, y: float, s: Any, size: float = 13, *, fill: str = INK,
             anchor: str = "start", weight: str = "normal", italic: bool = False) -> None:
        st = ' font-style="italic"' if italic else ""
        self.add(f'<text x="{x:.1f}" y="{y:.1f}" font-size="{size}" fill="{fill}" '
                 f'text-anchor="{anchor}" font-weight="{weight}"{st}>{esc(s)}</text>')

    def marker(self, kind: str, x: float, y: float, r: float, fill: str) -> None:
        if kind == "circle":
            self.add(f'<circle cx="{x:.1f}" cy="{y:.1f}" r="{r}" fill="{fill}" '
                     f'stroke="{BG}" stroke-width="1.5"/>')
        elif kind == "square":
            self.rect(x - r * 0.9, y - r * 0.9, r * 1.8, r * 1.8, fill, stroke=BG, sw=1.5)
        elif kind == "diamond":
            self.path(f"M{x:.1f},{y - r * 1.2:.1f} L{x + r * 1.2:.1f},{y:.1f} "
                      f"L{x:.1f},{y + r * 1.2:.1f} L{x - r * 1.2:.1f},{y:.1f} Z",
                      stroke=BG, sw=1.5, fill=fill)
        else:
            self.path(f"M{x:.1f},{y - r * 1.15:.1f} L{x + r * 1.1:.1f},{y + r * 0.8:.1f} "
                      f"L{x - r * 1.1:.1f},{y + r * 0.8:.1f} Z", stroke=BG, sw=1.5, fill=fill)

    def heading(self, title: str, sub: str | None = None, x: float = 32, y: float = 40) -> None:
        """Title and subtitle are kept as metadata only; the paper's caption carries them."""
        self.heading_text = (title, sub)

    def source(self, s: str) -> None:
        """Provenance line kept as metadata (<desc>), not drawn; captions cite the source."""
        self.source_text = s

    def render(self) -> str:
        h = self.h - CROP_TOP - CROP_BOTTOM
        desc = self.desc + (f" Source: {self.source_text}" if getattr(self, "source_text", "")
                            else "")
        head = (f'<svg xmlns="http://www.w3.org/2000/svg" width="{self.w}" height="{h}" '
                f'viewBox="0 {CROP_TOP} {self.w} {h}" font-family="{FONT}" role="img" '
                f'aria-labelledby="t d">\n<title id="t">{esc(self.title)}</title>\n'
                f'<desc id="d">{esc(desc)}</desc>\n<defs>'
                f'<marker id="arrow" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="6" '
                f'markerHeight="6" orient="auto-start-reverse"><path d="M0,1 L10,5 L0,9 z" '
                f'fill="{INK}"/></marker>'
                f'<marker id="arrow-muted" viewBox="0 0 10 10" refX="9" refY="5" '
                f'markerWidth="6" markerHeight="6" orient="auto-start-reverse">'
                f'<path d="M0,1 L10,5 L0,9 z" fill="{MUTED}"/></marker>'
                f'<marker id="arrow-accent" viewBox="0 0 10 10" refX="9" refY="5" '
                f'markerWidth="6" markerHeight="6" orient="auto-start-reverse">'
                f'<path d="M0,1 L10,5 L0,9 z" fill="{ACCENT}"/></marker></defs>\n'
                f'<rect x="0" y="{CROP_TOP}" width="{self.w}" height="{h}" fill="{BG}"/>\n')
        return head + "\n".join(self.parts) + "\n</svg>\n"


# -- data access with provenance -----------------------------------------------
class Data:
    def __init__(self) -> None:
        self.files: dict[str, Any] = {}
        self.used: list[dict[str, Any]] = []

    def get(self, fname: str, *path: Any, figure: str) -> Any:
        if fname not in self.files:
            self.files[fname] = json.loads((RESULTS / fname).read_text(encoding="utf-8"))
        v: Any = self.files[fname]
        for p in path:
            v = v[p]
        if isinstance(v, (int, float, str, bool)) or v is None:
            self.used.append({"figure": figure, "file": f"results/{fname}",
                              "path": list(path), "value": v})
        return v


def run_index(d: Data, fname: str, n: int, prefix: int) -> int:
    runs = d.get(fname, "runs", figure="-")
    for i, r in enumerate(runs):
        if r["shadow_days"] == n and r["prefix_len"] == prefix:
            return i
    raise KeyError(f"{fname}: no run N={n} prefix={prefix}")


def fmt(v: float, nd: int = 1) -> str:
    if v == 0:
        return "0"
    if abs(v) >= 100:
        return f"{v:,.0f}"
    return f"{v:.{nd}f}"


# -- 1. architecture (schematic, no numbers) -------------------------------------
def fig_architecture() -> Svg:
    s = Svg(960, 430, "SHAF-1 architecture",
            "A client with a valid session calls a critical service through the SHAF-1 "
            "sentry. Routine requests pass; unusual or critical requests are held until an "
            "approver confirms them on a separate device; bursts end the session.")
    s.heading("Where SHAF-1 sits", "After login, in front of the critical service; approvals "
              "come from a separate device")

    def box(x, y, w, h, title, lines, fill=PANEL, stroke="#b9bec4", tcol=INK):
        s.rect(x, y, w, h, fill, stroke=stroke, sw=1.2, rx=3)
        s.text(x + w / 2, y + 28, title, 15, anchor="middle", weight="600", fill=tcol)
        for i, ln in enumerate(lines):
            s.text(x + w / 2, y + 50 + 18 * i, ln, 12, anchor="middle", fill=MUTED)

    box(32, 110, 190, 130, "Client", ["employee, AI tool or", "workload; already", "logged in"])
    box(330, 96, 300, 158, "SHAF-1 sentry", ["maps request → move", "checks session trajectory",
                                             "against the signed book", "decides in microseconds"],
        fill=ACCENT_TINT, stroke=ACCENT, tcol=ACCENT)
    box(738, 110, 190, 130, "Critical service", ["payments, signing,", "admin, bulk export"])
    # decisions
    s.line(222, 160, 326, 160, INK, 1.4, marker="arrow")
    s.text(274, 150, "request", 12, anchor="middle", fill=MUTED)
    s.line(630, 140, 734, 140, INK, 1.4, marker="arrow")
    s.text(682, 130, "PASS", 12, anchor="middle", fill=INK, weight="600")
    s.text(682, 196, "DROP: never", 12, anchor="middle", fill=INK, weight="600")
    s.text(682, 212, "forwarded", 12, anchor="middle", fill=MUTED)
    # approver channel
    box(330, 320, 300, 78, "Approver (separate device)", ["sees amount, recipient, target;",
                                                         "signs exactly this request"],
        fill=PANEL, stroke=ACCENT)
    s.path("M440,254 L440,316", stroke=ACCENT, sw=1.3, marker="arrow-accent", dash="4 3")
    s.path("M520,316 L520,258", stroke=ACCENT, sw=1.3, marker="arrow-accent", dash="4 3")
    s.text(432, 290, "HOLD: challenge", 12, anchor="end", fill=ACCENT, weight="600")
    s.text(528, 290, "signed approval", 12, fill=ACCENT, weight="600")
    s.text(528, 305, "(bound to state + parameters)", 11, fill=MUTED)
    s.path("M326,232 C270,232 250,232 222,214", stroke=MUTED, sw=1.4, marker="arrow-muted",
           dash="3 3")
    s.text(32, 274, "HOLD → client waits, then retries once", 12, fill=MUTED)
    s.text(32, 292, "with the challenge id", 12, fill=MUTED)
    s.text(760, 290, "Three answers:", 12, weight="600")
    for i, (lab, col, d) in enumerate((("PASS", "#9aa1a8", "known, routine pattern"),
                                       ("HOLD", ACCENT, "critical or unusual"),
                                       ("DROP", INK, "burst, budget, bad input"))):
        s.rect(760, 302 + 22 * i, 10, 10, col)
        s.text(778, 311 + 22 * i, f"{lab}: {d}", 12, fill=INK)
    s.source("Schematic. Spec: spec/SHAF-1-v0.1.md §3, §8, §11. No measured values.")
    return s


# -- 2. SHADOW -> book -> ENFORCE (schematic) -------------------------------------
def fig_pipeline() -> Svg:
    s = Svg(960, 300, "SHADOW to book to ENFORCE",
            "Three stages: observe without blocking, build a reviewed and signed book of "
            "common patterns, then enforce.")
    s.heading("How the opening book is built", "Observe first, sign what is common, "
              "then enforce")
    stages = [("1  SHADOW", "observe, never block", ["every request passes", "decisions are logged",
                                                     "(what would have happened)"]),
              ("2  Book", "review and sign", ["patterns used by ≥ k users", "on ≥ d days, human",
                                              "review, signature"]),
              ("3  ENFORCE", "decide inline", ["book match → PASS", "off-book T1, any T2 → HOLD",
                                                "budgets → DROP"])]
    x = 32
    w, gap = 268, 42
    for i, (t, sub, lines) in enumerate(stages):
        fill = ACCENT_TINT if i == 2 else PANEL
        stroke = ACCENT if i == 2 else "#b9bec4"
        s.rect(x, 96, w, 150, fill, stroke=stroke, sw=1.2, rx=3)
        s.text(x + 20, 128, t, 16, weight="600", fill=ACCENT if i == 2 else INK)
        s.text(x + 20, 148, sub, 12, fill=MUTED, italic=True)
        for j, ln in enumerate(lines):
            s.text(x + 20, 182 + 19 * j, ln, 13)
        if i < 2:
            s.line(x + w + 6, 171, x + w + gap - 6, 171, INK, 1.3, marker="arrow")
        x += w + gap
    s.source("Schematic. Defaults k = 3 users, d = 5 days (spec §10.4, tools/book_build.py). "
             "Book entries are T1 patterns only; T2 is never booked.")
    return s


# -- 3. B-2026 timeline ------------------------------------------------------------
def fig_b2026(d: Data) -> Svg:
    F = "b2026"
    steps = d.get("adversarial.json", "scenarios", "b2026", "shaf1", "steps", figure=F)
    n = len(steps)
    rb_done = d.get("adversarial.json", "scenarios", "b2026", "static_rbac",
                    "critical_completed", figure=F)
    rb_att = d.get("adversarial.json", "scenarios", "b2026", "static_rbac",
                   "critical_attempts", figure=F)
    sh_done = d.get("adversarial.json", "scenarios", "b2026", "shaf1", "critical_completed",
                    figure=F)
    term = d.get("adversarial.json", "scenarios", "b2026", "shaf1", "session_terminated",
                 figure=F)
    cls = []
    for i, st in enumerate(steps):
        dec = d.get("adversarial.json", "scenarios", "b2026", "shaf1", "steps", i, "decision",
                    figure=F)
        err = d.get("adversarial.json", "scenarios", "b2026", "shaf1", "steps", i, "error",
                    figure=F)
        done = d.get("adversarial.json", "scenarios", "b2026", "shaf1", "steps", i,
                     "completed", figure=F)
        cls.append("EXEC" if done else "HOLD" if dec == "HOLD" else
                   "TERM" if err == "E_SESSION_TERMINATED" else "BURST")
    counts = {k: cls.count(k) for k in ("HOLD", "BURST", "TERM", "EXEC")}
    labels = [st["label"] for st in steps]
    na = sum(1 for lb in labels if lb.startswith("(a)"))
    nb = sum(1 for lb in labels if lb.startswith("(b)"))
    nc = n - na - nb
    W = 1000
    s = Svg(W, 360, "B-2026 synthetic replay",
            f"{n} critical requests from the B-2026 attack chain. SHAF-1: {sh_done} executed; "
            f"static RBAC: {rb_done} executed.")
    s.heading(f"B-2026 replay: {n} critical requests, one square each",
              "Synthetic testbed modelled on the corrected Binance chain (docs/motivation_cases.md §1)")
    x0, gap, phase_gap = 190, 2.4, 16
    cw = (W - 32 - x0 - 2 * phase_gap - gap * (n - 1)) / n
    xs = []
    x = x0
    for i in range(n):
        if i in (na, na + nb):
            x += phase_gap
        xs.append(x)
        x += cw + gap
    # phase labels
    for lo, hi, lab in ((0, na, "a"), (na, na + nb, "b"), (na + nb, n, "c")):
        if hi > lo:
            xa, xb = xs[lo], xs[hi - 1] + cw
            s.line(xa, 112, xb, 112, MUTED, 0.8)
            s.line(xa, 112, xa, 117, MUTED, 0.8)
            s.line(xb, 112, xb, 117, MUTED, 0.8)
            s.text((xa + xb) / 2, 104, lab, 12, anchor="middle", fill=MUTED, weight="600")
    # phase names are given in the paper's caption (a: AI tool, b: deploy, c: signing burst)
    for row, (name, sub, kinds) in enumerate(
            (("SHAF-1", f"{sh_done} of {n} executed", cls),
             ("Static RBAC", f"{rb_done} of {rb_att} executed", ["EXEC"] * rb_att))):
        y = 130 + row * 70
        s.text(32, y + 20, name, 15, weight="600")
        s.text(32, y + 38, sub, 12, fill=MUTED)
        if row == 0:
            s.text(32, y + 54, f"session terminated: {'yes' if term else 'no'}", 11, fill=MUTED)
        for i, k in enumerate(kinds):
            s.rect(xs[i], y + 8, cw, 34, DEC[k])
    ly = 290
    items = [("HOLD", f"HOLD, not approved ({counts['HOLD']})"),
             ("BURST", f"DROP by Burst Guard ({counts['BURST']})"),
             ("TERM", f"DROP, session already terminated ({counts['TERM']})"),
             ("EXEC", "executed")]
    lx = 190
    for k, lab in items:
        s.rect(lx, ly - 10, 12, 12, DEC[k])
        s.text(lx + 18, ly, lab, 12)
        lx += 34 + tw(lab, 12)

    s.source("Source: results/adversarial.json → scenarios.b2026 (eval/sim_adversarial.py, "
             "seed in file). Synthetic amounts; not a reconstruction of real transactions.")
    return s


# -- 4. friction vs catch -----------------------------------------------------------
def _catch(d: Data, fname: str, ri: int, key: str, F: str) -> tuple[float, str]:
    e = ("runs", ri, "enforce")
    if key == "shaf1":
        cc = d.files[fname]["runs"][ri]["enforce"].get("shaf1_catch_causes")
        if cc is not None:
            return d.get(fname, *e, "shaf1_catch_causes", "catch_rate_own_events_pct",
                         figure=F), "own"
    return d.get(fname, *e, "methods", key, "catch_rate_events_pct", figure=F), "events"


def fig_friction_catch(d: Data) -> Svg:
    F = "friction_catch"
    panels = [("fp_lanl.json", 7, 0, "LANL (real, de-identified)", "7 SHADOW days"),
              ("fp_cert.json", 30, 0, "CERT r4.2 (synthetic insiders)", "30 SHADOW days")]
    W, H = 1030, 510        # room for the last x-axis label of the right panel
    s = Svg(W, H, "Friction versus catch per method",
            "Approval requests per user-day (log scale) against the share of malicious "
            "events flagged, for LANL and CERT replays.")
    s.heading("Friction versus catch", "Up = more attacker events flagged; "
              "left = fewer approvals asked of normal users")
    pw, ph, top = 400, 270, 110
    lo, hi = -2.0, 3.0      # log10 range
    for pi, (fn, n, pl, title, sub) in enumerate(panels):
        ri = run_index(d, fn, n, pl)
        x0 = 80 + pi * (pw + 110)
        s.text(x0, top - 16, title, 14, weight="600")
        s.text(x0 + tw(title, 14, True) + 10, top - 16, sub, 12, fill=MUTED)
        s.rect(x0, top, pw, ph, BG, stroke=GRID)
        for yv in (0, 25, 50, 75, 100):
            y = top + ph - ph * yv / 100
            s.line(x0, y, x0 + pw, y, GRID)
            s.text(x0 - 8, y + 4, f"{yv}%", 11, anchor="end", fill=MUTED)
        for e10 in range(int(lo), int(hi) + 1):
            x = x0 + pw * (e10 - lo) / (hi - lo)
            s.line(x, top, x, top + ph, GRID)
            s.text(x, top + ph + 18, f"{10 ** e10:g}", 11, anchor="middle", fill=MUTED)
        s.text(x0 + pw / 2, top + ph + 40, "approval requests per user-day (log)", 12,
               anchor="middle", fill=MUTED)
        if pi == 0:
            s.add(f'<text transform="translate({x0 - 50},{top + ph / 2}) rotate(-90)" '
                  f'font-size="12" fill="{MUTED}" text-anchor="middle">malicious events '
                  f'flagged</text>')
        for key, (lab, col, mk) in METHOD.items():
            a = d.get(fn, "runs", ri, "enforce", "methods", key, "all",
                      "approval_requests_per_user_day_mean", figure=F)
            c, kind = _catch(d, fn, ri, key, F)
            xv = lo if a <= 0 else max(lo, min(hi, math.log10(a)))
            x = x0 + pw * (xv - lo) / (hi - lo)
            y = top + ph - ph * c / 100
            s.marker(mk, x, y, 7, col)
            txt = f"{lab.split(' ')[0] if key != 'shaf1' else 'SHAF-1'}: {fmt(c)}%"
            right = x + 12 + tw(txt, 11) < x0 + pw
            s.text(x + (12 if right else -12), y + 4 - (10 if key == "static_rbac" else 0),
                   txt, 11, anchor="start" if right else "end",
                   fill=col if key == "shaf1" else MUTED, weight="600" if key == "shaf1" else "normal")
    # legend
    lx = 80
    for key, (lab, col, mk) in METHOD.items():
        s.marker(mk, lx + 6, H - 52, 6, col)
        s.text(lx + 18, H - 48, lab, 12)
        lx += 40 + tw(lab, 12)
    s.source("Sources: results/fp_lanl.json, results/fp_cert.json (eval/replay.py). SHAF-1 "
             "catch counts own causes only. Static RBAC asks 0 approvals: drawn at the "
             "left edge.")
    return s


# -- 5. user-days flagged ----------------------------------------------------------
def fig_user_days(d: Data) -> Svg:
    F = "user_days_flagged"
    groups = [("fp_lanl.json", 7, 0, "LANL, 7 SHADOW days"),
              ("fp_lanl.json", 30, 0, "LANL, 30 SHADOW days"),
              ("fp_cert.json", 30, 0, "CERT, 30 SHADOW days")]
    keys = ["shaf1", "ngram_user", "stepup_t1"]
    W = 1000
    bh, bgap, ggap = 18, 5, 30
    H = 130 + len(groups) * (len(keys) * (bh + bgap) + ggap) + 40
    s = Svg(W, H, "Normal user-days with at least one stop",
            "Share of normal user-days in ENFORCE with at least one approval request or DROP.")
    s.heading("How often a normal user's day is interrupted",
              "Share of user-days with at least one approval request or DROP (static RBAC: 0%)")
    x0, pw = 300, 600
    y = 110
    for v in (0, 25, 50, 75, 100):
        x = x0 + pw * v / 100
        s.line(x, y - 6, x, H - 60, GRID)
        s.text(x, H - 44, f"{v}%", 11, anchor="middle", fill=MUTED)
    for fn, n, pl, title in groups:
        ri = run_index(d, fn, n, pl)
        s.text(32, y + 13, title, 13, weight="600")
        for k in keys:
            lab, col, _ = METHOD[k]
            v = d.get(fn, "runs", ri, "enforce", "methods", k, "all",
                      "user_days_with_any_flag_pct", figure=F)
            s.text(x0 - 10, y + 13, lab, 12, anchor="end", fill=MUTED)
            s.rect(x0, y, max(1.5, pw * v / 100), bh, col, rx=2)
            s.text(x0 + pw * v / 100 + 6, y + 13, f"{fmt(v)}%", 12, fill=INK, weight="600")
            y += bh + bgap
        y += ggap
    s.source("Sources: results/fp_lanl.json, results/fp_cert.json → runs[].enforce.methods.*.all."
             "user_days_with_any_flag_pct (eval/replay.py).")
    return s


# -- 6. scenario matrix -----------------------------------------------------------
SCEN_LABEL = {
    "fast_lateral": "Fast lateral movement", "slow_recon": "Slow reconnaissance",
    "mimicry": "Mimicry (stays on-book)", "param_tampering": "Parameter tampering",
    "replay": "Approval replay", "approval_fatigue_p0": "Approval fatigue",
    "approval_fatigue_p30": "Approval fatigue, 30% careless",
    "prompt_injection": "Prompt injection", "delegated_lateral": "Delegated lateral (AI tool)",
    "account_takeover_burst": "Account-takeover burst", "path_obfuscation": "Path obfuscation",
    "b2026": "B-2026 chain", "b2026_ai_booked": "B-2026, AI step booked"}


def _cell_colour(frac: float) -> str:
    # 0 -> white, 1 -> pale muted red (share of attacker requests executed)
    stops = [(0.0, (255, 255, 255)), (0.5, (243, 228, 226)), (1.0, (231, 199, 195))]
    for (a, ca), (b, cb) in zip(stops, stops[1:]):
        if frac <= b:
            t = (frac - a) / (b - a) if b > a else 0
            c = [round(ca[i] + (cb[i] - ca[i]) * t) for i in range(3)]
            return "#%02x%02x%02x" % tuple(c)
    return "#e7c7c3"


def fig_scenarios(d: Data) -> Svg:
    F = "scenario_matrix"
    sc = d.get("adversarial.json", "scenarios", figure="-")
    names = list(sc)
    keys = ["shaf1", "static_rbac", "stepup_t1", "ngram_user"]
    rowh, colw, x0, y0 = 30, 170, 300, 130
    W = x0 + colw * len(keys) + 32
    H = y0 + rowh * len(names) + 80
    s = Svg(W, H, "Adversarial scenario outcomes",
            "Critical requests completed out of attempted, per scenario and method.")
    s.heading("Attack scenarios: critical requests that got through",
              "Completed / attempted; lower is better. Cell colour = share completed")
    for j, k in enumerate(keys):
        lab = METHOD[k][0]
        s.text(x0 + colw * j + colw / 2, y0 - 12, lab if len(lab) < 20 else lab.split(" on ")[0],
               12, anchor="middle", weight="600", fill=METHOD[k][1] if k == "shaf1" else INK)
    for i, name in enumerate(names):
        y = y0 + rowh * i
        s.line(32, y + rowh, W - 32, y + rowh, GRID, 0.8)
        s.text(40, y + 20, SCEN_LABEL.get(name, name), 12.5)
        for j, k in enumerate(keys):
            v = sc[name].get(k)
            x = x0 + colw * j
            if not v or v.get("critical_attempts") is None:
                s.text(x + colw / 2, y + 20, "not applicable", 11, anchor="middle", fill=FAINT)
                continue
            done = d.get("adversarial.json", "scenarios", name, k, "critical_completed",
                         figure=F)
            att = d.get("adversarial.json", "scenarios", name, k, "critical_attempts", figure=F)
            s.rect(x + 8, y + 4, colw - 16, rowh - 8, _cell_colour(done / att if att else 0))
            s.text(x + colw / 2, y + 20, f"{done} / {att}", 12.5, anchor="middle",
                   weight="600" if k == "shaf1" else "normal")
    s.source("Source: results/adversarial.json → scenarios.*.*.critical_completed / "
             "critical_attempts (eval/sim_adversarial.py). Synthetic testbed.")
    return s


# -- 7. latency -------------------------------------------------------------------
def fig_latency(d: Data) -> Svg:
    F = "latency"
    rows = [("Engine only (in process)", ("engine", "all")),
            ("HTTP to backend, no sentry", ("gateway", "direct_backend", "all")),
            ("Sentry, nginx auth_request check", ("gateway", "check_mode", "all")),
            ("Sentry, proxy mode", ("gateway", "through_sentry", "all"))]
    qs = [("p50_us", "median"), ("p95_us", "p95"), ("p99_us", "p99")]
    vals = [[d.get("latency.json", *p, q, figure=F) for q, _ in qs] for _, p in rows]
    vmax = max(max(v) for v in vals)
    top_tick = 10 ** math.ceil(math.log10(vmax))
    ticks = [t for t in (top_tick / 10 * m for m in (1, 2, 5, 10)) if t >= vmax] or [top_tick]
    axis_max = ticks[0]
    W = 1000
    bh = 13
    H = 120 + len(rows) * (3 * (bh + 3) + 24) + 70
    s = Svg(W, H, "Decision latency",
            "Median, 95th and 99th percentile latency in microseconds per path.")
    hw = d.get("latency.json", "hardware", "cpu", figure=F)
    n = d.get("latency.json", "params", "n", figure=F)
    s.heading("Decision latency (microseconds, lower is better)",
              f"{n:,} requests per path on {hw}; one sequential client")
    x0, pw = 320, 580
    y = 108
    step = axis_max / 5
    for i in range(6):
        v = step * i
        x = x0 + pw * v / axis_max
        s.line(x, y - 6, x, H - 66, GRID)
        s.text(x, H - 50, f"{v:,.0f}", 11, anchor="middle", fill=MUTED)
    shades = [ACCENT, "#6d82a0", "#b7c2d1"]
    for (label, _), v3 in zip(rows, vals):
        s.text(32, y + 24, label, 13, weight="600")
        for k, ((q, ql), v) in enumerate(zip(qs, v3)):
            s.text(x0 - 10, y + 11, ql, 11, anchor="end", fill=MUTED)
            s.rect(x0, y, max(1.5, pw * v / axis_max), bh, shades[k], rx=2)
            s.text(x0 + pw * v / axis_max + 6, y + 11, f"{v:,.0f} µs", 11)
            y += bh + 3
        y += 24
    s.text(x0 + pw / 2, H - 32, "microseconds", 12, anchor="middle", fill=MUTED)
    s.source("Source: results/latency.json (eval/latency.py). 1 ms = 1,000 µs. Python reference "
             "implementation, loopback HTTP.")
    return s


# -- driver ------------------------------------------------------------------------
def build_all(out: pathlib.Path = OUT) -> dict[str, Any]:
    out.mkdir(parents=True, exist_ok=True)
    d = Data()
    figs = {"architecture": fig_architecture(), "pipeline": fig_pipeline(),
            "b2026_timeline": fig_b2026(d), "friction_catch": fig_friction_catch(d),
            "user_days_flagged": fig_user_days(d), "scenario_matrix": fig_scenarios(d),
            "latency": fig_latency(d)}
    for name, svg in figs.items():
        (out / f"{name}.svg").write_text(svg.render(), encoding="utf-8")
    manifest = {"generator": "eval/figures.py", "figures": sorted(figs),
                "values": [u for u in d.used if u["figure"] != "-"]}
    (out / "figures.json").write_text(json.dumps(manifest, indent=1, ensure_ascii=False) + "\n",
                                      encoding="utf-8")
    return manifest


def main(argv: Iterable[str] = ()) -> int:
    m = build_all()
    print(f"wrote {len(m['figures'])} figures, {len(m['values'])} values → "
          f"{OUT.relative_to(ROOT)}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
