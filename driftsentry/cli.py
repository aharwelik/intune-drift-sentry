#!/usr/bin/env python3
"""Command line interface for intune-drift-sentry.

    python -m driftsentry diff <baseline.json> <current.json> [options]

Options:
    --json         emit the full diff as machine-readable JSON
    --rollback     also print the ordered rollback plan (restores current to baseline)
    --receipt      print ONLY a proof-carrying-ops receipt for the rollback,
                   suitable for: ... --receipt | python -m pco verify -
    --fail-on L    exit 1 when drift at or above severity L is present;
                   L is one of high (default), medium, any, none

Exit code: 1 when the fail-on threshold is met, 0 otherwise, 2 on error.
"""
from __future__ import annotations

import json
import sys

from . import diff_snapshots, build_rollback, build_receipt


def _load(path: str) -> dict:
    with open(path, "r", encoding="utf-8") as fh:
        return json.load(fh)


def _threshold_hit(changes, fail_on: str) -> bool:
    if fail_on == "none":
        return False
    if fail_on == "any":
        return len(changes) > 0
    ranks = {"high": 3, "medium": 2, "low": 1}
    need = ranks.get(fail_on, 3)
    return any(ranks[c.severity] >= need for c in changes)


def main(argv: list[str] | None = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    if not argv or argv[0] in {"-h", "--help"} or argv[0] != "diff":
        print(__doc__)
        return 2

    args = argv[1:]
    flags = {a for a in args if a.startswith("--") and a != "--fail-on"}
    fail_on = "high"
    if "--fail-on" in args:
        i = args.index("--fail-on")
        if i + 1 < len(args):
            fail_on = args[i + 1]
    paths = [a for a in args if not a.startswith("--") and a != fail_on]
    if len(paths) != 2:
        print(__doc__)
        return 2

    try:
        snap_a, snap_b = _load(paths[0]), _load(paths[1])
    except (OSError, json.JSONDecodeError) as exc:
        print(f"error: could not read snapshot: {exc}", file=sys.stderr)
        return 2

    changes = diff_snapshots(snap_a, snap_b)

    if "--receipt" in flags:
        receipt = build_receipt(changes)
        if not receipt:
            print("{}")
            return 0
        print(json.dumps(receipt, indent=2))
        return 1 if _threshold_hit(changes, fail_on) else 0

    if "--json" in flags:
        out = {
            "changes": [c.to_dict() for c in changes],
            "summary": _summary(changes),
        }
        if "--rollback" in flags:
            out["rollback"] = build_rollback(changes)
        print(json.dumps(out, indent=2))
        return 1 if _threshold_hit(changes, fail_on) else 0

    # Human-readable.
    summ = _summary(changes)
    print("Intune configuration drift")
    print(f"  changes={summ['total']}  high={summ['high']}  medium={summ['medium']}  low={summ['low']}")
    if not changes:
        print("\nno drift: current configuration matches the baseline.")
        return 0
    print()
    for c in changes:
        sec = " [security]" if c.security_relevant else ""
        ident = f" {c.setting_id}" if c.setting_id else ""
        print(f"[{c.severity.upper()}] {c.type} on '{c.policy}'{ident}{sec}")
        if c.old is not None or c.new is not None:
            print(f"    {c.old!r} -> {c.new!r}")
        if c.detail:
            print(f"    {c.detail}")
    if "--rollback" in flags:
        print("\nROLLBACK PLAN (restores current to baseline)")
        for i, step in enumerate(build_rollback(changes), 1):
            print(f"  {i}. {step}")
    return 1 if _threshold_hit(changes, fail_on) else 0


def _summary(changes) -> dict:
    return {
        "total": len(changes),
        "high": sum(1 for c in changes if c.severity == "high"),
        "medium": sum(1 for c in changes if c.severity == "medium"),
        "low": sum(1 for c in changes if c.severity == "low"),
    }


if __name__ == "__main__":
    raise SystemExit(main())
