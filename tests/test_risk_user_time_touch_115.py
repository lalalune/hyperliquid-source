"""Node #115 risk user time touch (0x447ebf0): committed bodies compare, rebuild when possible."""
import copy
import json
import runpy
import shutil
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PACKET = ROOT / "research" / "work-items" / "RE-007-i3916-risk-user-time-touch"
SHARD = ROOT / "research" / "byte-windows" / "risk-user-time-touch.json"


def run(*args):
    return subprocess.run([sys.executable, str(PACKET / "verify.py"), *args], cwd=ROOT,
                          capture_output=True, text=True, check=False)


def can_rebuild():
    if not shutil.which("cargo"):
        return False
    probe = subprocess.run(["rustc", "+1.95.0", "--version"], capture_output=True, text=True, check=False)
    return probe.returncode == 0 and probe.stdout.startswith("rustc 1.95.0 ")


class RiskUserTimeTouch115Test(unittest.TestCase):
    def setUp(self):
        self.doc = json.loads((PACKET / "records.json").read_text())

    def test_committed_bodies_compare_with_target(self):
        proc = run()
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertIn("relocation-qualified 500/500 B", proc.stdout)
        self.assertIn(" 0 diffs", proc.stdout)

    @unittest.skipUnless(can_rebuild(), "rustc 1.95.0 unavailable")
    def test_rebuild_is_identical(self):
        proc = run("--rebuild")
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertIn("rebuilt twice identical", proc.stdout)

    def test_rebuild_rejects_callee_and_field_drift(self):
        check = runpy.run_path(str(PACKET / "verify.py"))["check_rebuilt"]
        body = (PACKET / "bodies.bin").read_bytes()
        original = self.doc["records"][0]["relocations"]
        for i, key, value in [
            (0, "symbol", original[1]["symbol"]),
            (0, "symbol", original[0]["symbol"].split(".llvm.")[0]),
            (0, "symbol", original[0]["symbol"] + ".extra"),
            (3, "symbol", original[3]["symbol"] + ".llvm.123"),
            (4, "symbol", original[4]["symbol"].split(".llvm.")[0] + ".llvm.4"),
            (6, "symbol", "_Unwind_Resume.llvm.1"),
            (7, "symbol", original[7]["symbol"] + "1"),
            (0, "offset", original[0]["offset"] + 1),
            (1, "addend", original[1]["addend"] + 1),
        ]:
            with self.subTest(i=i, key=key, value=value):
                changed = copy.deepcopy(self.doc)
                changed["records"][0]["relocations"][i][key] = value
                with self.assertRaisesRegex(ValueError, "drift|inconsistent callee"):
                    check(body, changed)

    def test_shard_windows_are_records(self):
        rows = {r["id"]: (r["start"], r["end"], r["component"]) for r in self.doc["records"]}
        windows = json.loads(SHARD.read_text())["windows"]
        self.assertTrue(windows)
        for window in windows:
            self.assertEqual((window["start"], window["end"], window["component"]), rows[window["id"]])


if __name__ == "__main__":
    unittest.main()
