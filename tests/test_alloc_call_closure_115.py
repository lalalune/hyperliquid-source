import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-002-node115-alloc-call-closure"
TAB = chr(9)


class AllocCallClosure(unittest.TestCase):
    def test_fresh_decode_equals_committed_output(self):
        out = subprocess.run([sys.executable, str(PACKET / "closure.py")], cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(out.returncode, 0, out.stderr)
        self.assertIn("closure.py: OK", out.stdout)

    def test_summary_numbers(self):
        s = json.loads((PACKET / "summary.json").read_text())
        self.assertEqual(s["windows"], 9644)
        self.assertEqual(s["targets"], 7578)
        kinds = s["targets_by_kind"]
        self.assertEqual((kinds["plt"], kinds["registered-start"], kinds["unregistered-fde"]), (1, 6955, 622))
        self.assertEqual(len(kinds), 3)
        self.assertEqual(s["unregistered_fde_bytes"], 580017)
        self.assertEqual(s["unregistered_by_owner"]["sysroot:alloc"], dict(functions=326, bytes=407698))

    def test_log_holds_the_cross_check(self):
        log = (PACKET / "offline.log").read_text()
        for line in ("2309b80 callers 8 sites 18", "23001a0 callers 8 sites 18", "29f5860 callers 4 sites 8"):
            self.assertIn(line, log)
        rows = (PACKET / "callees.tsv").read_text().splitlines()
        self.assertIn(TAB.join(["0x23001a0", "unregistered-fde", "sysroot:std", "330", "8", "18", "library-location"]), rows)
        self.assertIn(TAB.join(["0x29f5860", "unregistered-fde", "sysroot:alloc", "1222", "4", "8", "callers-dependency"]), rows)


if __name__ == "__main__":
    unittest.main()
