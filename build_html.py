#!/usr/bin/env python3
"""Inline the vendored vis-network bundle into index.html.

The frontend must work without a CDN: the whole point is a viewer you can run
air-gapped next to a database.  Keep vendor/vis-network.min.js checked in.
"""

import pathlib
import sys

ROOT = pathlib.Path(__file__).resolve().parent
TPL = ROOT / "index.template.html"
VENDOR = ROOT / "vendor" / "vis-network.min.js"
OUT = ROOT / "index.html"


def main() -> int:
    if not VENDOR.exists():
        print(f"missing {VENDOR} — run scripts/fetch_vendor.sh", file=sys.stderr)
        return 1
    html = TPL.read_text()
    if "__VIS__" not in html:
        print("template has no __VIS__ placeholder", file=sys.stderr)
        return 1
    out = html.replace("__VIS__", VENDOR.read_text())
    OUT.write_text(out)
    print(f"wrote {OUT.name}: {len(out):,} bytes")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
