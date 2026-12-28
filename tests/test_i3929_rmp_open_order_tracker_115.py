"""Replay of RE-002-i3929-rmp-open-order-tracker (node 115, issue 3929)."""
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-002-i3929-rmp-open-order-tracker"
sys.path.insert(0, str(ROOT / "tools"))
from byte_progress import load_registry  # noqa: E402


class RmpOpenOrderTracker(unittest.TestCase):
    def test_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-002-i3929-rmp-open-order-tracker/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'bodies.bin', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/base/Cargo.toml', 'harness/base/src/lib.rs', 'harness/s10/Cargo.toml', 'harness/s10/src/lib.rs', 'harness/s11/Cargo.toml', 'harness/s11/src/lib.rs', 'harness/s12/Cargo.toml', 'harness/s12/src/lib.rs', 'harness/src/main.rs', 'harness/vals/Cargo.toml', 'harness/vals/src/lib.rs', 'offline.log', 'records.json', 'verify.py'])
        for line in (PACKET / "MANIFEST.sha256").read_text().splitlines():
            digest, name = line.split(maxsplit=1)
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)

    def test_replay_and_controls(self):
        out = subprocess.run([sys.executable, str(PACKET / "verify.py")], capture_output=True, text=True, check=True).stdout
        self.assertIn(out.strip(), (PACKET / "offline.log").read_text())

    def test_window_owners(self):
        records = {r["start"]: r for r in json.loads((PACKET / "records.json").read_text())["records"]}
        mine = [w for w in load_registry(ROOT)["windows"] if w["source"]["path"].startswith(PACKET.relative_to(ROOT).as_posix() + "/")]
        self.assertTrue(mine)
        for w in mine:
            r = records[w["start"]]
            self.assertEqual(w["end"], r["end"])
            if r["crate"] == "first-party":
                # UserData::serialize is Hyperliquid code of the order book state, not a dependency.
                self.assertEqual(w["component"], "orderbook")
                self.assertNotIn("dependency", w)
            else:
                self.assertEqual(w["component"], "foundation")
                self.assertEqual(w["dependency"], "vendored-crates")


if __name__ == "__main__":
    unittest.main()
