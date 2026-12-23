"""RE-009 abci call-target closure (issue 3923): targets.tsv lists every function that a counted abci
function calls, jumps to or takes the address of, and an independent objdump decode agrees with it."""
import csv
import json
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-009-node115-abci-call-target-closure"
COLS = ("target_va", "size", "counted_callers", "inventory_set")


class AbciCallTargetClosureTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        subprocess.run([sys.executable, str(PACKET / "calltargets.py"), "--out", cls.tmp.name], check=True, cwd=ROOT,
                       capture_output=True)
        cls.out = Path(cls.tmp.name)
        cls.rows = list(csv.DictReader((cls.out / "targets.tsv").open(), delimiter="\t"))
        cls.committed = list(csv.DictReader((PACKET / "targets.tsv").open(), delimiter="\t"))

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def test_binary_columns_reproduce(self):
        self.assertEqual([tuple(r[c] for c in COLS) for r in self.rows],
                         [tuple(r[c] for c in COLS) for r in self.committed])
        self.assertEqual(len(self.committed), 2096)

    def test_classes_only_move_towards_registered(self):
        # The EVM writers changed IDs. Their target addresses must still have windows.
        order = {"unregistered": 0, "registered": 1, "counted": 1}
        for new, old in zip(self.rows, self.committed):
            if old["class"] == "counted":
                self.assertEqual(new["class"], "counted", old["target_va"])
            self.assertGreaterEqual(order[new["class"]], order[old["class"]], old["target_va"])

    def test_evm_writers_survive_reader_registration(self):
        packet = PACKET.parent / "RE-011-node115-i17906-evm-writers"
        result = subprocess.run([sys.executable, "-B", str(packet / "replay.py")],
                                cwd=ROOT, capture_output=True)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(result.stdout, (packet / "replay.log").read_bytes())

    def test_committed_summary_matches_committed_table(self):
        s = json.loads((PACKET / "summary.json").read_text())
        for cls in ("counted", "registered", "unregistered"):
            rows = [r for r in self.committed if r["class"] == cls]
            self.assertEqual(s["by_class"][cls], {"targets": len(rows), "bytes": sum(int(r["size"]) for r in rows)})

    @unittest.skipUnless(shutil.which("objdump"), "GNU objdump not installed")
    def test_objdump_decode_agrees(self):
        p = subprocess.run([sys.executable, str(PACKET / "verify.py")], cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        self.assertIn("disagreements 0", p.stdout)
        self.assertIn("control drop caller of 0x14c3950: detected", p.stdout)


if __name__ == "__main__":
    unittest.main()
