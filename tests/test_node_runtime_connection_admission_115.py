"""#3927. Keep the physical listener tables and the two incomplete polls separate."""
import copy
import json
from pathlib import Path
import runpy
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-012-i3927-connection-admission"


class ListenerAdmission(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.probe = runpy.run_path(str(PACKET / "verify.py"))
        cls.image = cls.probe["load_target"]()
        cls.builds = json.loads((PACKET / "compiler.json").read_bytes())

    def test_full_replay(self):
        out = subprocess.run([sys.executable, "-B", str(PACKET / "verify.py")], cwd=ROOT,
                             capture_output=True, text=True)
        self.assertEqual(out.returncode, 0, out.stderr)
        records = json.loads((PACKET / "records.json").read_bytes())
        self.assertEqual(records["controls"], dict(byte=64, omitted=4, moved=4, substituted=4))
        for row, (table, drop, poll, flag) in zip(records["tables"], [
                (0x64478B8, 0x2A9FCA0, 0x2AD6560, 1), (0x64478D8, 0x2A9E0F0, 0x2AD5980, 0)], strict=True):
            self.assertEqual(row["address"], table)
            self.assertEqual([f["addend"] for f in row["relocations"]], [drop, poll])
            self.assertTrue(row["drop"]["unwind_equal"])
            self.assertEqual(row["drop"]["fields"], 36)
            result = row["poll"]
            self.assertEqual((result["compiled"], result["size"]), (3052, 3038))
            self.assertEqual(result["child_flag"], flag)
            self.assertEqual(len(result["paired_operands"]), 74)
            self.assertEqual(result["unwind_differences"], ["range", "cfa", "lsda"])

    def test_crossed_methods_and_flags(self):
        for slot, error in [(0, "listener methods"), (1, "child flag")]:
            builds = copy.deepcopy(self.builds)
            builds["tuned"]["6"]["methods"][slot] = builds["tuned"]["5"]["methods"][slot]
            with self.assertRaisesRegex(ValueError, error):
                self.probe["compare"](self.image, builds)

    def test_wrong_cleanup_and_layout(self):
        for case, error in [("width", "future layout"), ("drop", "drop or unwind"),
                            ("slot", "method slots"), ("field", "drop field")]:
            builds = copy.deepcopy(self.builds)
            table = builds["tuned"]["6"]
            drop = table["methods"][0]
            if case == "width":
                table["body"] = table["body"][:-2]
            elif case == "drop":
                drop["body"] = "00" + drop["body"][2:]
            elif case == "slot":
                table["methods"][1]["offset"] -= 8
            else:
                drop["fields"][0]["addend"] = 0
            with self.assertRaisesRegex(ValueError, error):
                self.probe["compare"](self.image, builds)


if __name__ == "__main__":
    unittest.main()
