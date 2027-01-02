"""log 0.4.28 NopLogger methods, its dyn Log vtable and log::LOGGER are raw-equal in node 115 (Refs 11389)."""
import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-002-i11389-log-noplogger"


class LogNopLogger115Test(unittest.TestCase):
    def test_verify_and_registry(self):
        done = subprocess.run([sys.executable, "-B", str(PACKET / "match.py")], capture_output=True, text=True, cwd=ROOT)
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertIn(done.stdout, (PACKET / "offline.log").read_text(encoding='utf-8'))
        self.assertIn("3 windows, 5 bytes, 5 raw-equal bytes; data 64 B", done.stdout)
        reg = json.loads((ROOT / "research/byte-windows.json").read_text(encoding='utf-8'))["windows"]
        mine = sorted(w["start"] for w in reg if w["id"].startswith("node115-i11389-log-noplogger-fn-"))
        self.assertEqual(mine, [0x4735AD0, 0x4735AE0, 0x4735AF0])
        shard = json.loads((ROOT / "research/data-windows/dep-vendored-crates-log-noplogger.json").read_text(encoding='utf-8'))
        self.assertEqual([(w["address"], w["size"]) for w in shard["data_windows"]], [(0x6494520, 48), (0x64FDBD0, 16)])
        self.assertIn("research/data-windows/dep-vendored-crates-log-noplogger.json",
                      json.loads((ROOT / "research/data-windows.json").read_text(encoding='utf-8'))["shards"])


if __name__ == "__main__":
    unittest.main()
