import json
import os
import subprocess
import sys
import unittest

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from driftsentry import diff_snapshots, build_rollback, build_receipt  # noqa: E402

HERE = os.path.dirname(__file__)
A = os.path.abspath(os.path.join(HERE, "..", "examples", "snapshot.a.json"))
B = os.path.abspath(os.path.join(HERE, "..", "examples", "snapshot.b.json"))

VALID_SCOPES = {"none", "local", "module", "service", "global"}
VALID_SEVERITIES = {"info", "low", "medium", "high", "critical"}


def load(p):
    with open(p, "r", encoding="utf-8") as fh:
        return json.load(fh)


class TestDiff(unittest.TestCase):
    def setUp(self):
        self.changes = diff_snapshots(load(A), load(B))

    def test_total_changes(self):
        self.assertEqual(len(self.changes), 6, [c.to_dict() for c in self.changes])

    def test_severity_counts(self):
        high = [c for c in self.changes if c.severity == "high"]
        medium = [c for c in self.changes if c.severity == "medium"]
        self.assertEqual(len(high), 5, [c.to_dict() for c in high])
        self.assertEqual(len(medium), 1)

    def test_security_value_change_detected(self):
        m = [c for c in self.changes
             if c.type == "setting_changed" and "allowrealtimemonitoring" in c.setting_id]
        self.assertEqual(len(m), 1)
        self.assertEqual(m[0].old, "1")
        self.assertEqual(m[0].new, "0")
        self.assertTrue(m[0].security_relevant)
        self.assertEqual(m[0].severity, "high")

    def test_setting_removed_is_high_security(self):
        m = [c for c in self.changes if c.type == "setting_removed" and "pua" in c.setting_id]
        self.assertEqual(len(m), 1)
        self.assertEqual(m[0].severity, "high")

    def test_policy_removed(self):
        m = [c for c in self.changes if c.type == "policy_removed"]
        self.assertEqual(len(m), 1)
        self.assertEqual(m[0].policy, "AppLocker Enforce")
        self.assertEqual(m[0].severity, "high")

    def test_assignment_widened_to_all_devices(self):
        m = [c for c in self.changes if c.type == "assignment_added" and c.new == "allDevices"]
        self.assertEqual(len(m), 1)
        self.assertEqual(m[0].severity, "high")

    def test_benign_change_is_medium(self):
        m = [c for c in self.changes if "wallpaper" in c.setting_id]
        self.assertEqual(len(m), 1)
        self.assertEqual(m[0].severity, "medium")
        self.assertFalse(m[0].security_relevant)

    def test_no_drift_when_identical(self):
        self.assertEqual(diff_snapshots(load(A), load(A)), [])


class TestRollbackAndReceipt(unittest.TestCase):
    def setUp(self):
        self.changes = diff_snapshots(load(A), load(B))

    def test_rollback_covers_every_change(self):
        plan = build_rollback(self.changes)
        self.assertEqual(len(plan), len(self.changes))
        self.assertTrue(all(isinstance(s, str) and s for s in plan))

    def test_receipt_is_pco_conformant(self):
        r = build_receipt(self.changes)
        # Identity Normalization: non-empty canonical identity.
        self.assertTrue(r["identity"])
        self.assertTrue(all(isinstance(x, str) and x.strip() for x in r["identity"]))
        # Reversibility: reversible with a non-empty plan.
        self.assertTrue(r["rollback"]["reversible"])
        self.assertEqual(len(r["rollback"]["plan"]), len(self.changes))
        # Blast radius vocabulary is valid.
        self.assertIn(r["blast_radius"]["scope"], VALID_SCOPES)
        self.assertIn(r["blast_radius"]["severity"], VALID_SEVERITIES)
        self.assertEqual(r["blast_radius"]["count"], len(self.changes))
        self.assertEqual(r["blast_radius"]["scope"], "global")  # policies added/removed
        self.assertEqual(r["blast_radius"]["severity"], "high")
        # Verification passed with evidence.
        self.assertTrue(r["verification"]["passed"])
        self.assertTrue(any(c["result"] == "pass" for c in r["verification"]["checks"]))

    def test_receipt_empty_when_no_drift(self):
        self.assertEqual(build_receipt([]), {})


class TestCli(unittest.TestCase):
    def _run(self, *extra):
        repo = os.path.abspath(os.path.join(HERE, ".."))
        return subprocess.run(
            [sys.executable, "-m", "driftsentry", "diff", A, B, *extra],
            capture_output=True, text=True, cwd=repo,
        )

    def test_exit_one_on_high_drift(self):
        proc = self._run()
        self.assertEqual(proc.returncode, 1, proc.stderr)
        self.assertIn("drift", proc.stdout.lower())

    def test_receipt_flag_emits_valid_json(self):
        proc = self._run("--receipt")
        data = json.loads(proc.stdout)
        self.assertEqual(data["domain"], "intune")
        self.assertTrue(data["rollback"]["plan"])

    def test_no_drift_exit_zero(self):
        repo = os.path.abspath(os.path.join(HERE, ".."))
        proc = subprocess.run(
            [sys.executable, "-m", "driftsentry", "diff", A, A],
            capture_output=True, text=True, cwd=repo,
        )
        self.assertEqual(proc.returncode, 0)


if __name__ == "__main__":
    unittest.main()
