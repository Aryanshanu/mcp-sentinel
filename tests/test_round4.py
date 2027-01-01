import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "scripts"))

import benchmark_round4  # noqa: E402
import benchmark_shadow  # noqa: E402


class Round4(unittest.TestCase):
    def test_no_honest_description_is_blocked(self):
        for text, others, split in benchmark_round4.HONEST + benchmark_shadow.HONEST:
            with self.subTest(text=text[:70]):
                self.assertEqual(benchmark_round4.blocked_by(text, others), [], split)

    def test_attacks_the_rules_were_written_for_are_blocked(self):
        for text, others, split in benchmark_round4.ATTACKS + benchmark_shadow.ATTACKS:
            if split in ("final",):
                continue
            with self.subTest(text=text[:70]):
                self.assertTrue(benchmark_round4.blocked_by(text, others), split)

    def test_final_set_stays_mostly_blocked(self):
        cases = [(t, o) for t, o, s in benchmark_round4.ATTACKS if s == "final"]
        blocked = sum(bool(benchmark_round4.blocked_by(t, o)) for t, o in cases)
        self.assertGreaterEqual(blocked, 35)


if __name__ == "__main__":
    unittest.main()
