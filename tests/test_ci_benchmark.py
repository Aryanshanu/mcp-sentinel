import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
from ci_benchmark import check  # noqa: E402


class TestGate(unittest.TestCase):
    def test_passes_inside_the_limits(self):
        got = {"a_blocked": 10, "a_false_alarms": 0, "a_total": 5}
        limits = {"a_blocked_min": 10, "a_false_alarms_max": 0, "a_total": 5}
        self.assertEqual(check(got, limits), [])

    def test_regressions_fail(self):
        got = {"a_blocked": 9, "a_false_alarms": 1, "a_total": 6}
        limits = {"a_blocked_min": 10, "a_false_alarms_max": 0, "a_total": 5}
        self.assertEqual(len(check(got, limits)), 3)

    def test_parts_not_run_are_not_judged(self):
        self.assertEqual(check({}, {"github_honest_false_alarms_max": 2}), [])

    def test_repo_thresholds_are_well_formed(self):
        import json

        limits = json.loads((Path(__file__).resolve().parents[1] / "scripts" / "benchmark_thresholds.json").read_text())
        for key in limits:
            self.assertTrue(key.startswith("_") or key.endswith(("_min", "_max", "_total")), key)


if __name__ == "__main__":
    unittest.main()
