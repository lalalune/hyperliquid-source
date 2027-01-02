"""RE-010 #3914: node #115 system-address balance test 0x3c0bdb0 rebuilds to the target bytes outside 9 relocation fields."""
import json
from pathlib import Path
from shutil import which
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-010-node115-system-full-balance-identity"


class SystemFullBalanceIdentity115Tests(unittest.TestCase):
    def test_packet_replays(self):
        if which("cargo") is None or not (ROOT / "artifacts/node/115/hl-node").exists():
            self.skipTest("cargo or the node #115 artifact is unavailable")
        out = subprocess.run([sys.executable, "-B", str(PACKET / "verify.py")], cwd=ROOT,
                             check=True, capture_output=True, text=True).stdout
        self.assertEqual(json.loads(out.strip().splitlines()[-1]), [393, 357, 357])

    def test_registry_row(self):
        sys.path.insert(0, str(ROOT / "tools"))
        from byte_progress import load_registry
        reg = load_registry(ROOT)
        row, = [w for w in reg["windows"] if w["id"] == "node115-i3914-l1-shared-system-full-balance-3c0bdb0"]
        self.assertEqual((row["start"], row["end"]), (0x3c0bdb0, 0x3c0bf39))
        records = json.loads((PACKET / "records.json").read_text(encoding='utf-8'))
        self.assertEqual(len(records["relocations"]), 9)
        self.assertTrue(records["comparison"]["relocation_qualified"])
        self.assertEqual(records["comparison"]["equal_non_relocation_bytes"], 357)
        self.assertEqual(records["target_body_sha256"], row["target_body_sha256"])


if __name__ == "__main__":
    unittest.main()
