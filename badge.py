#!/usr/bin/env python3
"""Apple-grade SVG badge generator: 'Litmiq Grade | A+'. Usage: badge.py A+ [out.svg]"""
import sys
from xml.sax.saxutils import escape

COLORS = {"A+": "#1A7F45", "A": "#1E863A", "B": "#2563EB", "C": "#946200", "D": "#B4530A", "F": "#D32F34", "?": "#6E6E73"}
CHAR_W = 6.6  # approx width per char at 11px SF font


def _tw(text):
    return int(round(len(text) * CHAR_W + 14))


def badge_svg(grade, label="Litmiq Grade"):
    grade = grade if grade in COLORS else "?"
    color = COLORS[grade]
    lw, rw = _tw(label), _tw(grade) + 2
    w, h = lw + rw, 22
    lab, gr = escape(label), escape(grade)
    return (
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{w}" height="{h}" viewBox="0 0 {w} {h}" role="img" aria-label="{lab}: {gr}">'
        f'<title>{lab}: {gr}</title>'
        '<linearGradient id="s" x2="0" y2="100%"><stop offset="0" stop-color="#fff" stop-opacity=".12"/>'
        '<stop offset="1" stop-opacity=".08"/></linearGradient>'
        f'<clipPath id="r"><rect width="{w}" height="{h}" rx="6"/></clipPath>'
        '<g clip-path="url(#r)">'
        f'<rect width="{lw}" height="{h}" fill="#1D1D1F"/>'
        f'<rect x="{lw}" width="{rw}" height="{h}" fill="{color}"/>'
        f'<rect width="{w}" height="{h}" fill="url(#s)"/>'
        '</g>'
        '<g fill="#fff" text-anchor="middle" font-family="-apple-system,BlinkMacSystemFont,\'SF Pro Text\',\'Helvetica Neue\',Arial,sans-serif" font-size="11" font-weight="600" letter-spacing=".1">'
        f'<text x="{lw / 2}" y="15" fill="#fff" fill-opacity=".95">{lab}</text>'
        f'<text x="{lw + rw / 2}" y="15">{gr}</text>'
        '</g></svg>'
    )


def write_badge(grade, out):
    with open(out, "w", encoding="utf-8") as fh:
        fh.write(badge_svg(grade))
    return out


if __name__ == "__main__":
    g = sys.argv[1] if len(sys.argv) > 1 else "?"
    svg = badge_svg(g)
    if len(sys.argv) > 2:
        write_badge(g, sys.argv[2]); print(sys.argv[2])
    else:
        print(svg)
