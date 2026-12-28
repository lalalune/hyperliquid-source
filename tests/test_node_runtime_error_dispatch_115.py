"""Replay #115 error dispatch and both CLI error layouts offline."""
import copy
import json
from pathlib import Path
import runpy
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-012-i3927-error-dispatch-tables"


class RuntimeErrorDispatch(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.records = json.loads((PACKET / "records.json").read_bytes())
        cls.tables = {row["role"]: row for row in cls.records["tables"]}
        cls.builds = json.loads((PACKET / "compiler.json").read_bytes())

    def test_replay(self):
        result = subprocess.run([sys.executable, "-B", str(PACKET / "verify.py")], cwd=ROOT,
                                capture_output=True, text=True)
        self.assertEqual(result.returncode, 0, result.stderr + result.stdout)
        self.assertIn("4 tables 128 raw-equal bytes", result.stdout)
        self.assertEqual(self.records["controls"], dict(byte=128, moved=8, omitted=8, substituted=8))

    def test_callers_and_slots(self):
        for key, table, reads, drop, fmt in [
            ("wallet", 0x6443E38, [2910, 2973], 0x29EC070, 0x1457040),
            ("server", 0x6447428, [608], 0x2AAF970, 0x2E723F0),
            ("replica", 0x649CC58, [236], 0x4DF4C50, 0x4E00BF0),
            ("command", 0x64AAE40, [4137], 0x5630000, 0x46EF6D0),
        ]:
            row = self.tables[key]
            self.assertEqual((row["address"], row["reads"]), (table, reads))
            self.assertEqual([r["addend"] for r in row["relocations"]], [drop, fmt])
            for kind in ("caller", "drop", "isolated" if key == "replica" else "debug"):
                self.assertTrue(row[kind]["comparison"]["relocation_qualified"])
        self.assertEqual(self.tables["server"]["caller"]["unwind_differences"], ["cfa"])
        integrated = self.tables["replica"]["debug"]
        self.assertEqual((integrated["compiled"], integrated["size"]), (652, 796))

    def test_validator_and_drop(self):
        self.assertEqual(self.records["validator"], dict(callback=0x5654920, display=0x46EF710,
                         tag=179, case=0x46F259A, message="Parse CValidator"))
        drop = self.records["cli_drop"]
        self.assertEqual(drop["baseline"]["comparison"]["non_relocation_difference_offsets"],
                         [300, 301, 381, 382, 449])
        self.assertEqual(drop["checked"], 225)
        self.assertEqual(drop["io"]["address"], 0x5631740)
        self.assertEqual(drop["nested"]["address"], 0x563CEC0)

    def test_wrong_switch_arm_and_helper(self):
        verify = runpy.run_path(str(PACKET / "verify.py"))
        image = verify["load_target"]()
        builds = copy.deepcopy(self.builds)
        cases = builds["command"]["cases"]
        cases[0] ^= 1
        with self.assertRaisesRegex(ValueError, "drop case"):
            verify["cli_drop"](image, builds)
        cases[0] ^= 1
        builds["command"]["helpers"]["io"] = builds["command"]["helpers"]["nested"]
        with self.assertRaisesRegex(ValueError, "helper call"):
            verify["cli_drop"](image, builds)
