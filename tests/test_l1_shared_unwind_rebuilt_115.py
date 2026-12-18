import importlib.util
import json
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-001-i3914-l1-shared-unwind-rebuilt"
SPEC = importlib.util.spec_from_file_location("l1_shared_unwind_rebuilt_115", PACKET / "verify.py")
verify = importlib.util.module_from_spec(SPEC)
sys.modules["l1_shared_unwind_rebuilt_115"] = verify
SPEC.loader.exec_module(verify)


def tools_ready():
    if not all(shutil.which(x) for x in ("rustc", "cargo", "cc")):
        return False
    try:
        out = subprocess.run(["rustc", "+1.95.0", "--version"], capture_output=True, text=True, timeout=60)
    except (OSError, subprocess.SubprocessError):
        return False
    return out.returncode == 0 and out.stdout.startswith("rustc 1.95.0")


class L1SharedUnwindRebuilt115(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.records = json.loads((PACKET / "records.json").read_text())["records"]
        cls.target = verify.Image(verify.TARGET)

    def test_node_records_reproduce(self):
        for row in self.records:
            self.assertEqual(verify.record(self.target, int(row["start"], 16), row["size"]), row["node"])
            self.assertTrue(all(row["equal"].values()), row["start"])

    def test_records_are_not_interchangeable(self):
        by_start = {row["start"]: row["node"] for row in self.records}
        self.assertNotEqual(by_start["0x469a0e0"], by_start["0x469a190"])
        self.assertNotEqual(by_start["0x46f3fc0"], by_start["0x38bcb80"])
        self.assertEqual(len({json.dumps(n, sort_keys=True) for n in by_start.values()}), 22)

    @unittest.skipUnless(tools_ready(), "rustc 1.95.0, cargo and cc unavailable")
    def test_rebuilt_records_are_equal(self):
        with tempfile.TemporaryDirectory() as td:
            rows = verify.compare(self.target, verify.build(Path(td)))
        self.assertEqual(rows, self.records)


if __name__ == "__main__":
    unittest.main()
