"""Dependency free SVG charts for the report (capacity test and any other numeric series).

Every chart is a complete `<svg>` with a viewBox, a title and a description for screen readers, and a
colorblind safe palette (Okabe-Ito). The x axis is categorical: the stages of a ramp double in size, so
equal spacing reads better than a linear axis.
"""
from __future__ import annotations

import html
import math

W, H = 760, 380
ML, MR, MT, MB = 70, 28, 48, 64

PALETTE = {"blue": "#0072B2", "orange": "#E69F00", "green": "#009E73", "red": "#D55E00",
           "sky": "#56B4E9", "purple": "#CC79A7", "grey": "#8A8A8A", "ink": "#222222", "grid": "#E3E3E3"}
FONT = "font-family='Segoe UI, Helvetica, Arial, sans-serif'"


def esc(x):
    return html.escape(str(x), quote=True)


def nice_ceiling(value):
    """Smallest 1, 2, 2.5, 5 or 10 times a power of ten that is at least `value` (for a clean axis top)."""
    if value <= 0:
        return 1.0
    exp = math.floor(math.log10(value))
    for m in (1, 2, 2.5, 5, 10):
        top = m * 10 ** exp
        if top >= value * 1.0000001:
            return float(top)
    return float(10 ** (exp + 1))


def fmt_number(v, decimals=None):
    if decimals is not None:
        return f"{v:.{decimals}f}"
    return f"{v:.0f}" if abs(v - round(v)) < 1e-9 else f"{v:.1f}"


class _Frame:
    """Plot area with the mapping from data to pixels, the grid and the axis labels."""

    def __init__(self, title, desc, xlabels, ymax, xlabel, ylabel, yfmt=fmt_number, ticks=5):
        self.n = max(1, len(xlabels))
        self.ymax = ymax
        self.w, self.h = W - ML - MR, H - MT - MB
        self.parts = [
            f"<svg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 {W} {H}' role='img' "
            f"aria-labelledby='t d' width='100%' preserveAspectRatio='xMidYMid meet' {FONT}>",
            f"<title id='t'>{esc(title)}</title><desc id='d'>{esc(desc)}</desc>",
            f"<rect x='0' y='0' width='{W}' height='{H}' fill='#FFFFFF'/>",
            f"<text x='{ML}' y='26' font-size='15' font-weight='600' fill='{PALETTE['ink']}'>{esc(title)}</text>",
        ]
        for i in range(ticks + 1):
            value = ymax * i / ticks
            y = self.y(value)
            self.parts.append(f"<line x1='{ML}' y1='{y:.1f}' x2='{W - MR}' y2='{y:.1f}' stroke='{PALETTE['grid']}' stroke-width='1'/>")
            self.parts.append(f"<text x='{ML - 8}' y='{y + 4:.1f}' font-size='11' text-anchor='end' fill='#555'>{esc(yfmt(value))}</text>")
        for i, label in enumerate(xlabels):
            self.parts.append(f"<text x='{self.x(i):.1f}' y='{H - MB + 18}' font-size='11' text-anchor='middle' fill='#555'>{esc(label)}</text>")
        self.parts.append(f"<line x1='{ML}' y1='{MT + self.h}' x2='{W - MR}' y2='{MT + self.h}' stroke='#555' stroke-width='1'/>")
        self.parts.append(f"<line x1='{ML}' y1='{MT}' x2='{ML}' y2='{MT + self.h}' stroke='#555' stroke-width='1'/>")
        self.parts.append(f"<text x='{ML + self.w / 2:.1f}' y='{H - MB + 40}' font-size='12' text-anchor='middle' fill='#333'>{esc(xlabel)}</text>")
        self.parts.append(f"<text transform='translate(16 {MT + self.h / 2:.1f}) rotate(-90)' font-size='12' text-anchor='middle' fill='#333'>{esc(ylabel)}</text>")

    def x(self, i):
        return ML + self.w * (i + 0.5) / self.n

    def y(self, value):
        value = max(0.0, min(value, self.ymax))
        return MT + self.h * (1 - value / self.ymax) if self.ymax else MT + self.h

    def hline(self, value, label, color):
        if value is None or value > self.ymax:
            return
        y = self.y(value)
        self.parts.append(f"<line x1='{ML}' y1='{y:.1f}' x2='{W - MR}' y2='{y:.1f}' stroke='{color}' stroke-width='1.5' stroke-dasharray='6 4'/>")
        self.parts.append(f"<text x='{W - MR - 4}' y='{y - 5:.1f}' font-size='11' text-anchor='end' fill='{color}'>{esc(label)}</text>")

    def legend(self, items):
        x = ML
        for name, color in items:
            self.parts.append(f"<rect x='{x}' y='{H - 16}' width='12' height='12' rx='2' fill='{color}'/>")
            self.parts.append(f"<text x='{x + 17}' y='{H - 6}' font-size='11' fill='#333'>{esc(name)}</text>")
            x += 26 + 6.4 * len(str(name))

    def vmarker(self, index, label, color):
        x = self.x(index)
        self.parts.append(f"<line x1='{x:.1f}' y1='{MT}' x2='{x:.1f}' y2='{MT + self.h}' stroke='{color}' stroke-width='1.5' stroke-dasharray='3 3'/>")
        near_right = x > ML + self.w * 0.7
        self.parts.append(f"<text x='{x + (-4 if near_right else 4):.1f}' y='{MT + 12}' font-size='11' "
                          f"text-anchor='{'end' if near_right else 'start'}' fill='{color}'>{esc(label)}</text>")

    def svg(self):
        return "\n".join(self.parts + ["</svg>"])


def line_chart(title, desc, xlabels, series, xlabel, ylabel, ymax=None, hlines=(), markers=(), bands=(),
               yfmt=fmt_number):
    """Lines over a categorical x axis.

    series  : [{name, values, color}]
    hlines  : [{value, label, color}] dashed threshold lines
    markers : [{index, label, color}] vertical lines, for example the maximum or the stop point
    bands   : [{low, high, color, label}] shaded background ranges (for example the Apdex ratings)
    """
    # Threshold lines never stretch the axis: a far away limit would squash the data. One that is out of range is not drawn.
    top = ymax if ymax is not None else nice_ceiling(max([v for s in series for v in s["values"]] + [0]) * 1.1)
    f = _Frame(title, desc, xlabels, top, xlabel, ylabel, yfmt)
    for b in bands:
        y1, y2 = f.y(b["high"]), f.y(b["low"])
        f.parts.append(f"<rect x='{ML}' y='{y1:.1f}' width='{f.w}' height='{y2 - y1:.1f}' fill='{b['color']}' opacity='0.14'/>")
        f.parts.append(f"<text x='{W - MR - 6}' y='{min(y2 - 4, y1 + 12):.1f}' font-size='10' text-anchor='end' fill='#555'>{esc(b['label'])}</text>")
    for h in hlines:
        f.hline(h["value"], h["label"], h["color"])
    for m in markers:
        f.vmarker(m["index"], m["label"], m["color"])
    for s in series:
        pts = " ".join(f"{f.x(i):.1f},{f.y(v):.1f}" for i, v in enumerate(s["values"]))
        f.parts.append(f"<polyline points='{pts}' fill='none' stroke='{s['color']}' stroke-width='2.4' stroke-linejoin='round'/>")
        for i, v in enumerate(s["values"]):
            f.parts.append(f"<circle cx='{f.x(i):.1f}' cy='{f.y(v):.1f}' r='3.6' fill='#fff' stroke='{s['color']}' stroke-width='2'>"
                           f"<title>{esc(s['name'])}: {esc(yfmt(v))} ({esc(xlabels[i])})</title></circle>")
    if len(series) == 1:  # one series: label the values directly, easier to read than the axis
        s = series[0]
        for i, v in enumerate(s["values"]):
            f.parts.append(f"<text x='{f.x(i):.1f}' y='{f.y(v) - 9:.1f}' font-size='10' text-anchor='middle' fill='{s['color']}'>{esc(yfmt(v))}</text>")
    f.legend([(s["name"], s["color"]) for s in series])
    return f.svg()


def stacked_bar_chart(title, desc, xlabels, stacks, xlabel, ylabel, ymax=None, hlines=(), yfmt=fmt_number):
    """Stacked bars: stacks is [{name, values, color}], values in the unit of the y axis."""
    totals = [sum(s["values"][i] for s in stacks) for i in range(len(xlabels))]
    top = ymax if ymax is not None else nice_ceiling(max(totals + [h["value"] for h in hlines] + [0]) * 1.1)
    f = _Frame(title, desc, xlabels, top, xlabel, ylabel, yfmt)
    bar = min(54.0, f.w / f.n * 0.62)
    for h in hlines:
        f.hline(h["value"], h["label"], h["color"])
    for i in range(len(xlabels)):
        base = 0.0
        for s in stacks:
            v = s["values"][i]
            if v <= 0:
                continue
            y_top, y_bottom = f.y(base + v), f.y(base)
            f.parts.append(f"<rect x='{f.x(i) - bar / 2:.1f}' y='{y_top:.1f}' width='{bar:.1f}' height='{max(0.5, y_bottom - y_top):.1f}' fill='{s['color']}'>"
                           f"<title>{esc(s['name'])}: {esc(yfmt(v))} ({esc(xlabels[i])})</title></rect>")
            base += v
    f.legend([(s["name"], s["color"]) for s in stacks])
    return f.svg()


def bar_chart(title, desc, labels, values, xlabel, ylabel, color=None, yfmt=fmt_number):
    """Plain bars with the value printed above each one."""
    color = color or PALETTE["blue"]
    top = nice_ceiling(max(values + [0]) * 1.15)
    f = _Frame(title, desc, labels, top, xlabel, ylabel, yfmt)
    bar = min(54.0, f.w / f.n * 0.6)
    for i, v in enumerate(values):
        y = f.y(v)
        f.parts.append(f"<rect x='{f.x(i) - bar / 2:.1f}' y='{y:.1f}' width='{bar:.1f}' height='{max(0.5, f.y(0) - y):.1f}' fill='{color}'/>")
        f.parts.append(f"<text x='{f.x(i):.1f}' y='{y - 5:.1f}' font-size='10' text-anchor='middle' fill='#333'>{esc(yfmt(v))}</text>")
    return f.svg()
