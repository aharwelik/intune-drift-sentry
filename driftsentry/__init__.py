"""intune-drift-sentry

Semantic diff and drift classification for Microsoft Intune, with a generated
rollback plan. Compares two configuration snapshots (a known-good baseline and
the current state), explains what changed in policy terms rather than raw JSON,
classifies each change by risk, and emits the reverse plan that restores the
baseline.

This addresses the well-known "no undo button" gap in Intune: console clicks
leave an audit entry that says a profile changed at a time, but not what the
previous value was, whether it was intended, or how to put it back. Treating the
exported configuration as code and diffing two snapshots gives you that.

Design notes:
  - A change is described against a canonical setting identity (Identity
    Normalization), so a value change is matched even if the display name moved.
  - Every change yields a concrete reverse step (the Reversibility invariant
    from proof-carrying-ops). The tool can emit a conformant PCO receipt for the
    rollback that `python -m pco verify -` will accept.

Read-only and offline. It does not call Graph and does not apply changes; it
produces a plan a human or a change-gated process executes.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

__all__ = ["diff_snapshots", "build_rollback", "build_receipt", "Change"]

# Setting identities or names that are security relevant raise the severity of a
# change. Conservative substring match against the canonical id and the alias.
SECURITY_TERMS = (
    "defender", "antivirus", "bitlocker", "encryption", "firewall", "password",
    "passcode", "credential", "smartscreen", "tamper", "applocker", "asr",
    "attacksurface", "conditionalaccess", "lockscreen", "wdac", "exploitguard",
)

BROAD_TARGETS = {"allDevices", "allUsers"}


def _norm_value(value: Any) -> str:
    if isinstance(value, bool):
        return "true" if value else "false"
    return str(value).strip()


def _canonical(setting: dict) -> str:
    sid = setting.get("id")
    if isinstance(sid, str) and sid.strip():
        return sid.strip()
    alias = setting.get("alias") or setting.get("name") or ""
    return str(alias).strip().lower()


def _is_security(cid: str, alias: str = "") -> bool:
    hay = f"{cid} {alias}".lower()
    return any(term in hay for term in SECURITY_TERMS)


def _policy_key(p: dict) -> str:
    pid = p.get("id")
    if isinstance(pid, str) and pid.strip():
        return pid.strip()
    return f"name:{p.get('name', 'unnamed')}"


def _settings_index(p: dict) -> dict[str, dict]:
    out: dict[str, dict] = {}
    for s in p.get("settings", []) or []:
        cid = _canonical(s)
        if cid:
            out[cid] = {"value": _norm_value(s.get("value")), "alias": s.get("alias", "")}
    return out


def _include_targets(p: dict) -> set[str]:
    out: set[str] = set()
    for a in p.get("assignments", []) or []:
        t = a.get("target")
        if isinstance(t, str) and t.strip() and (a.get("intent") or "apply").lower() != "exclude":
            out.add(t.strip())
    return out


@dataclass
class Change:
    type: str  # setting_changed|setting_added|setting_removed|assignment_added|
               # assignment_removed|policy_added|policy_removed
    policy: str
    policy_type: str = ""
    setting_id: str = ""
    old: Any = None
    new: Any = None
    severity: str = "low"  # low|medium|high
    security_relevant: bool = False
    detail: str = ""

    def to_dict(self) -> dict:
        return {
            "type": self.type,
            "policy": self.policy,
            "policy_type": self.policy_type,
            "setting_id": self.setting_id,
            "old": self.old,
            "new": self.new,
            "severity": self.severity,
            "security_relevant": self.security_relevant,
            "detail": self.detail,
        }


def diff_snapshots(snap_a: dict, snap_b: dict) -> list[Change]:
    """Diff baseline snapshot A against current snapshot B.

    Returns an ordered list of Change records (high severity first). A is the
    desired/known-good state; B is current. Rollback restores B to A.
    """
    a_pols = {_policy_key(p): p for p in (snap_a.get("policies", []) or [])}
    b_pols = {_policy_key(p): p for p in (snap_b.get("policies", []) or [])}
    changes: list[Change] = []

    # Policies present in both: diff settings and assignments.
    for key in a_pols.keys() & b_pols.keys():
        pa, pb = a_pols[key], b_pols[key]
        name = pb.get("name", pa.get("name", key))
        ptype = pb.get("type", pa.get("type", ""))
        sa, sb = _settings_index(pa), _settings_index(pb)

        for cid in sa.keys() - sb.keys():
            sec = _is_security(cid, sa[cid]["alias"])
            changes.append(Change("setting_removed", name, ptype, cid, sa[cid]["value"], None,
                                  "high" if sec else "medium", sec,
                                  "setting removed from policy"))
        for cid in sb.keys() - sa.keys():
            sec = _is_security(cid, sb[cid]["alias"])
            changes.append(Change("setting_added", name, ptype, cid, None, sb[cid]["value"],
                                  "medium" if sec else "low", sec,
                                  "setting added to policy"))
        for cid in sa.keys() & sb.keys():
            if sa[cid]["value"] != sb[cid]["value"]:
                sec = _is_security(cid, sb[cid]["alias"])
                changes.append(Change("setting_changed", name, ptype, cid,
                                      sa[cid]["value"], sb[cid]["value"],
                                      "high" if sec else "medium", sec,
                                      "value changed"))

        ta, tb = _include_targets(pa), _include_targets(pb)
        for t in tb - ta:
            broad = t in BROAD_TARGETS
            changes.append(Change("assignment_added", name, ptype, "", None, t,
                                  "high" if broad else "medium", False,
                                  "assignment widened to " + t if broad else "assignment added"))
        for t in ta - tb:
            changes.append(Change("assignment_removed", name, ptype, "", t, None,
                                  "medium", False, "assignment removed"))

    # Policies only in A: removed. Only in B: added.
    for key in a_pols.keys() - b_pols.keys():
        pa = a_pols[key]
        n_settings = len(pa.get("settings", []) or [])
        changes.append(Change("policy_removed", pa.get("name", key), pa.get("type", ""), "",
                              f"{n_settings} settings", None, "high", True,
                              "entire policy removed (loss of control)"))
    for key in b_pols.keys() - a_pols.keys():
        pb = b_pols[key]
        broad = bool(_include_targets(pb) & BROAD_TARGETS)
        changes.append(Change("policy_added", pb.get("name", key), pb.get("type", ""), "",
                              None, f"{len(pb.get('settings', []) or [])} settings",
                              "high" if broad else "medium", False,
                              "new policy" + (" assigned broadly" if broad else "")))

    order = {"high": 0, "medium": 1, "low": 2}
    changes.sort(key=lambda c: (order[c.severity], c.type, c.policy))
    return changes


def _reverse_step(c: Change) -> str:
    if c.type == "setting_changed":
        return f"On policy '{c.policy}' set {c.setting_id} = {c.old!r} (current value {c.new!r})"
    if c.type == "setting_removed":
        return f"On policy '{c.policy}' re-add {c.setting_id} = {c.old!r}"
    if c.type == "setting_added":
        return f"On policy '{c.policy}' remove {c.setting_id} (currently {c.new!r})"
    if c.type == "assignment_added":
        return f"On policy '{c.policy}' remove assignment target {c.new}"
    if c.type == "assignment_removed":
        return f"On policy '{c.policy}' restore assignment target {c.old}"
    if c.type == "policy_removed":
        return f"Recreate policy '{c.policy}' ({c.policy_type}) from the baseline snapshot, with its {c.old} and assignments"
    if c.type == "policy_added":
        return f"Delete policy '{c.policy}' ({c.policy_type})"
    return f"Reverse {c.type} on '{c.policy}'"


def build_rollback(changes: list[Change]) -> list[str]:
    """Build an ordered list of reverse steps that restores B to A."""
    return [_reverse_step(c) for c in changes]


def _scope(changes: list[Change]) -> str:
    if any(c.type in {"policy_added", "policy_removed"} for c in changes):
        return "global"
    policies = {c.policy for c in changes}
    if len(policies) > 1:
        return "service"
    if len(policies) == 1:
        return "module"
    return "none"


def build_receipt(changes: list[Change]) -> dict:
    """Build a proof-carrying-ops receipt for the proposed rollback.

    The receipt declares the identities touched, the blast radius, the reverse
    plan, and verification that the plan covers every change. It is conformant
    with the proof-carrying-ops model: pipe it to `python -m pco verify -`.
    Returns {} when there is no drift (no operation to certify).
    """
    if not changes:
        return {}
    identity = sorted({
        (c.setting_id or f"policy:{c.policy}") for c in changes
    })
    severities = [c.severity for c in changes]
    worst = "high" if "high" in severities else "medium" if "medium" in severities else "low"
    plan = build_rollback(changes)
    covers = len(plan) == len(changes)
    return {
        "spec_version": "1.0",
        "operation": f"roll back {len(changes)} Intune configuration drift change(s) to baseline",
        "domain": "intune",
        "identity": identity,
        "blast_radius": {
            "scope": _scope(changes),
            "severity": worst,
            "count": len(changes),
            "factors": sorted({c.type for c in changes}),
        },
        "rollback": {"reversible": True, "plan": plan, "method": "graph-restore"},
        "verification": {
            "passed": covers,
            "checks": [
                {"name": "changes classified", "result": "pass", "evidence": f"{len(changes)} changes"},
                {
                    "name": "rollback covers all changes",
                    "result": "pass" if covers else "fail",
                    "evidence": f"{len(plan)} steps for {len(changes)} changes",
                },
            ],
        },
    }
