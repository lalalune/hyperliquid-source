"""RE-010 #3914: node #115 spot tick-size helper 0x3be2a50 rebuilds to the target bytes outside 10 relocation fields."""
import glob
import json
import os
from pathlib import Path
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-010-node115-tick-size-identity"
CRATES = ("indexmap-2.10.0.crate", "hashbrown-0.15.2.crate")


def crates_cached():
    home = Path(os.environ.get("CARGO_HOME", Path.home() / ".cargo"))
    return all(glob.glob(str(home / "registry/cache/*" / c)) for c in CRATES)


class TickSizeIdentity115Tests(unittest.TestCase):
    def test_packet_replays(self):
        if not crates_cached():
            self.skipTest("indexmap 2.10.0 / hashbrown 0.15.2 not in the local cargo cache (offline build)")
        out = subprocess.run([sys.executable, "-B", str(PACKET / "verify.py")], cwd=ROOT,
                             check=True, capture_output=True, text=True).stdout
        self.assertEqual(json.loads(out.strip().splitlines()[-1]), [807, 767, 767])

    def test_registry_row(self):
        sys.path.insert(0, str(ROOT / "tools"))
        from byte_progress import load_registry
        reg = load_registry(ROOT)
        row, = [w for w in reg["windows"] if w["id"] == "node115-i3914-l1-shared-tick-size-3be2a50"]
        self.assertEqual((row["start"], row["end"]), (0x3be2a50, 0x3be2d77))
        records = json.loads((PACKET / "records.json").read_text())
        self.assertEqual(len(records["relocations"]), 10)
        self.assertTrue(records["comparison"]["relocation_qualified"])
        self.assertEqual(records["target_body_sha256"], row["target_body_sha256"])


if __name__ == "__main__":
    unittest.main()
