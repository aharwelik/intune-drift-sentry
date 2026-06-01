#!/usr/bin/env python3
"""Fail (exit 1) if any tracked text file contains emoji code points.

Used both locally and in CI as a hard "no emoji" gate. Scans the repository
working tree, skipping binary files, VCS metadata, and the asset banner.
"""
import os
import sys

# Emoji and pictographic ranges plus the variation selector that renders text
# as emoji. Deliberately conservative: covers the common offenders without
# flagging ordinary punctuation, box-drawing, or accented Latin text.
EMOJI_RANGES = [
    (0x1F300, 0x1FAFF),  # Misc symbols, pictographs, supplemental, extended-A
    (0x1F000, 0x1F0FF),  # Mahjong, dominoes, playing cards
    (0x2600, 0x27BF),    # Misc symbols + dingbats
    (0x2B00, 0x2BFF),    # Misc symbols and arrows (stars, etc.)
    (0xFE00, 0xFE0F),    # Variation selectors
    (0x1F1E6, 0x1F1FF),  # Regional indicators (flags)
]

SKIP_DIRS = {".git", "__pycache__", ".venv", "venv", "node_modules", ".mypy_cache"}
SKIP_SUFFIXES = (".png", ".jpg", ".jpeg", ".gif", ".ico", ".pdf", ".zip", ".woff", ".woff2")


def is_emoji(cp: int) -> bool:
    return any(lo <= cp <= hi for lo, hi in EMOJI_RANGES)


def scan_file(path: str):
    hits = []
    try:
        with open(path, "r", encoding="utf-8") as fh:
            for lineno, line in enumerate(fh, 1):
                for ch in line:
                    if is_emoji(ord(ch)):
                        hits.append((lineno, repr(ch), hex(ord(ch))))
    except (UnicodeDecodeError, OSError):
        return []  # binary or unreadable: skip
    return hits


def main(root: str = ".") -> int:
    failures = 0
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
        for name in filenames:
            if name.endswith(SKIP_SUFFIXES):
                continue
            path = os.path.join(dirpath, name)
            for lineno, ch, cp in scan_file(path):
                print(f"EMOJI {path}:{lineno} {ch} ({cp})")
                failures += 1
    if failures:
        print(f"\nFAIL: found {failures} emoji code point(s).")
        return 1
    print("OK: no emoji code points found.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1] if len(sys.argv) > 1 else "."))
