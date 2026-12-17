"""Node 115 leverage-default check 0x448b970: complete relocation-qualified body."""
import json
import shutil
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PACKET = ROOT / "research" / "work-items" / "RE-007-node115-risk-leverage-default"
EXPECTED = ("0x448b970..0x448b9cd: target FDE 93 B, built "
            "leverage_default::AssetEntry::is_default 93 B, all bytes outside one call operand agree; "
            "target direct calls ['0x420adb0']")


def run(*args):
    return subprocess.run([sys.executable, str(PACKET / "verify.py"), *args], cwd=ROOT,
                          capture_output=True, text=True, check=False)


def can_rebuild():
    if not shutil.which("cargo") or not shutil.which("readelf") or not shutil.which("objdump"):
        return False
    probe = subprocess.run(["rustc", "+1.95.0", "--version"], capture_output=True, text=True, check=False)
    return probe.returncode == 0 and probe.stdout.startswith("rustc 1.95.0 ")


class LeverageDefault115Test(unittest.TestCase):
    def test_committed_body_is_checked(self):
        proc = run()
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertIn(EXPECTED, proc.stdout)

    @unittest.skipUnless(can_rebuild(), "cargo/rustc 1.95.0 unavailable")
    def test_rebuild_is_identical(self):
        proc = run("--rebuild")
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertIn("rebuilt twice identical", proc.stdout)

    def test_window_is_complete(self):
        doc = json.loads((PACKET / "records.json").read_text())
        rec, = doc["records"]
        self.assertEqual((rec["start"], rec["end"], rec["target_fde_bytes"]), (0x448B970, 0x448B9CD, 93))
        self.assertEqual(rec["built_bytes"], rec["target_fde_bytes"])
        self.assertEqual([(r["offset"], r["resolved"]) for r in rec["relocations"]], [(40, "0x420adb0")])
        windows = json.loads((ROOT / "research" / "byte-windows.json").read_text())["windows"]
        ours = [w for w in windows if w["id"] == rec["id"]]
        self.assertEqual(len(ours), 1)
        self.assertNotIn("comparison_mode", ours[0])


if __name__ == "__main__":
    unittest.main()
