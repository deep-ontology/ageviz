"""DAT-626: every node (fill, label-colour) pair must be readable.

The graph viewer picks node fills from PALETTE in index.template.html and
labels them with TEXT_DARK or TEXT_LIGHT depending on the fill's WCAG
relative luminance (textColorFor).  A light-green fill paired with the old
hard-coded near-white label was unreadable, so this test computes the WCAG
2.1 contrast ratio for every pair that can ship and fails below 4.5:1.

The values under test are parsed straight out of index.template.html so a
palette or threshold change in the template is what gets validated — no
mirrored copy of the palette lives here.
"""

import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
TEMPLATE = ROOT / "index.template.html"

MIN_CONTRAST = 4.5
WEIGHTS = (0.2126, 0.7152, 0.0722)


def relative_luminance(hex_color: str) -> float:
    """WCAG 2.1 relative luminance of an #rrggbb colour."""
    m = re.fullmatch(r"#([0-9a-fA-F]{6})", hex_color)
    if not m:
        raise ValueError(f"not an #rrggbb colour: {hex_color!r}")
    lum = 0.0
    for i, weight in enumerate(WEIGHTS):
        channel = int(m.group(1)[i * 2 : i * 2 + 2], 16) / 255
        channel = channel / 12.92 if channel <= 0.03928 else ((channel + 0.055) / 1.055) ** 2.4
        lum += weight * channel
    return lum


def contrast_ratio(a: str, b: str) -> float:
    la, lb = relative_luminance(a), relative_luminance(b)
    lighter, darker = max(la, lb), min(la, lb)
    return (lighter + 0.05) / (darker + 0.05)


def template_source() -> str:
    return TEMPLATE.read_text()


def parse_palette(source: str) -> list[str]:
    m = re.search(r"\bvar PALETTE\s*=\s*\[([^\]]+)\]", source)
    if not m:
        raise AssertionError("PALETTE not found in index.template.html")
    return re.findall(r"#[0-9a-fA-F]{6}", m.group(1))


def parse_label_style_colors(source: str) -> list[str]:
    block = re.search(r"\bvar LABEL_STYLE\s*=\s*\{(.*?)\};", source, re.S)
    if not block:
        raise AssertionError("LABEL_STYLE not found in index.template.html")
    return re.findall(r"#[0-9a-fA-F]{6}", block.group(1))


def parse_text_colors(source: str) -> tuple[str, str]:
    m = re.search(
        r"\bvar TEXT_DARK\s*=\s*\"(#[0-9a-fA-F]{6})\"\s*,\s*TEXT_LIGHT\s*=\s*\"(#[0-9a-fA-F]{6})\"",
        source,
    )
    if not m:
        raise AssertionError("TEXT_DARK/TEXT_LIGHT not found in index.template.html")
    return m.group(1), m.group(2)


def parse_threshold(source: str) -> float:
    m = re.search(r"\btextColorFor.{0,120}?relLum\(fill\)\s*>=\s*([0-9.]+)", source)
    if not m:
        raise AssertionError("textColorFor threshold not found in index.template.html")
    return float(m.group(1))


class TestLabelContrast(unittest.TestCase):
    def setUp(self):
        src = template_source()
        self.palette = parse_palette(src)
        self.label_style = parse_label_style_colors(src)
        self.text_dark, self.text_light = parse_text_colors(src)
        self.threshold = parse_threshold(src)

    def chosen_text(self, fill: str) -> str:
        """Mirror of textColorFor() in index.template.html."""
        return self.text_dark if relative_luminance(fill) >= self.threshold else self.text_light

    def test_template_exists_and_parses(self):
        self.assertTrue(TEMPLATE.exists(), "index.template.html missing")
        self.assertGreaterEqual(len(self.palette), 1)
        self.assertNotEqual(self.text_dark.lower(), self.text_light.lower())

    def test_palette_has_no_duplicate_fills(self):
        self.assertEqual(len(self.palette), len({c.lower() for c in self.palette}))

    def test_every_palette_pair_meets_wcag_aa(self):
        for fill in self.palette:
            text = self.chosen_text(fill)
            ratio = contrast_ratio(fill, text)
            self.assertGreaterEqual(
                ratio,
                MIN_CONTRAST,
                f"fill {fill} with label {text} has contrast {ratio:.2f}:1 "
                f"(needs >= {MIN_CONTRAST}:1) — unreadable node label",
            )

    def test_every_label_style_pair_meets_wcag_aa(self):
        for fill in self.label_style:
            text = self.chosen_text(fill)
            ratio = contrast_ratio(fill, text)
            self.assertGreaterEqual(
                ratio,
                MIN_CONTRAST,
                f"LABEL_STYLE fill {fill} with label {text} has contrast "
                f"{ratio:.2f}:1 (needs >= {MIN_CONTRAST}:1)",
            )

    def test_no_fill_sits_in_the_dead_zone(self):
        """A fill that fails 4.5:1 against BOTH text colours is unfixable by
        the luminance rule — reject it outright at palette-definition time."""
        for fill in self.palette + self.label_style:
            worst = max(
                contrast_ratio(fill, self.text_dark),
                contrast_ratio(fill, self.text_light),
            )
            self.assertGreaterEqual(
                worst,
                MIN_CONTRAST,
                f"fill {fill} is mid-tone (best possible contrast {worst:.2f}:1 "
                f"< {MIN_CONTRAST}:1) — darken or lighten it",
            )

    def test_chosen_text_is_the_higher_contrast_side(self):
        """textColorFor must pick the text colour that actually reads better,
        so a mid-threshold tweak can never silently pair light-on-light."""
        for fill in self.palette + self.label_style:
            chosen = self.chosen_text(fill)
            other = self.text_light if chosen == self.text_dark else self.text_dark
            self.assertGreaterEqual(
                contrast_ratio(fill, chosen),
                contrast_ratio(fill, other),
                f"textColorFor picks the worse colour for fill {fill}",
            )

    def test_light_green_regression(self):
        """The reported bug: light fills must never get the near-white label."""
        light_green = "#aee048"
        self.assertGreater(contrast_ratio(light_green, self.text_dark), MIN_CONTRAST)
        self.assertLess(contrast_ratio(light_green, self.text_light), MIN_CONTRAST)
        self.assertEqual(self.chosen_text(light_green), self.text_dark)


if __name__ == "__main__":
    unittest.main()
