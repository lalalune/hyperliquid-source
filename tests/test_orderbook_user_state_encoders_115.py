import hashlib
import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
NAME = "RE-006-i3915-book-user-state-encoders"
PACKET = ROOT / "research/work-items" / NAME
TARGET = ROOT / "artifacts/node/115/hl-node"
WANT = {0x59160A0: 1417, 0x5916810: 834, 0x5916B60: 1560, 0x5917360: 834, 0x59176B0: 1560, 0x5917CD0: 1417}


class BookUserStateEncoders115Test(unittest.TestCase):
    def test_manifest(self) -> None:
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-006-i3915-book-user-state-encoders/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'bodies.bin', 'cases.json', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/b/Cargo.toml', 'harness/b/src/main.rs', 'harness/k/Cargo.toml', 'harness/k/src/lib.rs', 'harness/l/Cargo.toml', 'harness/l/src/lib.rs', 'offline.log', 'records.json', 'verify.py'])
        for line in (PACKET / "MANIFEST.sha256").read_text().splitlines():
            digest, rel = line.split(None, 1)
            self.assertEqual(hashlib.sha256((PACKET / rel).read_bytes()).hexdigest(), digest, rel)

    def test_registered_windows(self) -> None:
        shard = f"research/byte-windows/{NAME.lower()}.json"
        self.assertIn(shard, json.loads((ROOT / "research/byte-windows.json").read_text())["shards"])
        rows = json.loads((ROOT / shard).read_text())["windows"]
        self.assertEqual({r["start"]: r["end"] - r["start"] for r in rows}, WANT)

    @unittest.skipUnless(TARGET.is_file() and TARGET.stat().st_size > 1 << 20, "node #115 binary not present")
    def test_replay_with_controls(self) -> None:
        proc = subprocess.run([sys.executable, "-B", str(PACKET / "verify.py"), "--controls"], cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(proc.returncode, 0, proc.stdout[-2000:] + proc.stderr[-2000:])


if __name__ == "__main__":
    unittest.main()
