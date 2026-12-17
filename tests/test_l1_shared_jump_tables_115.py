import importlib.util
import json
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-001-i3914-l1-shared-jump-tables"
SPEC = importlib.util.spec_from_file_location("l1_shared_jump_tables_115", PACKET / "verify.py")
verify = importlib.util.module_from_spec(SPEC)
sys.modules["l1_shared_jump_tables_115"] = verify
SPEC.loader.exec_module(verify)


def rustc_ready():
    if shutil.which("rustc") is None or shutil.which("cc") is None:
        return False
    try:
        out = subprocess.run(["rustc", "+1.95.0", "--version"], capture_output=True, text=True, timeout=60)
    except (OSError, subprocess.SubprocessError):
        return False
    return out.returncode == 0 and out.stdout.startswith("rustc 1.95.0")


class L1SharedJumpTables115(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.records = json.loads((PACKET / "records.json").read_text())
        cls.target = verify.Image(verify.TARGET)

    def test_target_tables_match_records(self):
        for row in self.records["functions"]:
            f = next(x for x in verify.FUNCTIONS if hex(x["start"]) == row["start"])
            got = verify.tables(self.target, f["start"], f["size"], f["entries"])
            self.assertEqual([dict(t, table=hex(t["table"])) for t in got], row["target_tables"])
            self.assertTrue(row["equal"])

    def test_swapped_arms_are_rejected(self):
        self.assertEqual(verify.controls(self.target, self.records["functions"]), len(verify.FUNCTIONS))

    @unittest.skipUnless(rustc_ready(), "rustc 1.95.0 and cc unavailable")
    def test_rebuilt_tables_are_equal(self):
        with tempfile.TemporaryDirectory() as td:
            rows = verify.compare(self.target, verify.build(Path(td)))
        self.assertEqual(rows, self.records["functions"])


if __name__ == "__main__":
    unittest.main()
