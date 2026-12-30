"""Replay of RE-002-i3929-rmp-cloid-pair-seq (node 115, issue 3929)."""
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-002-i3929-rmp-cloid-pair-seq"
sys.path.insert(0, str(ROOT / "tools"))
from byte_progress import load_registry  # noqa: E402


class RmpCloidPairSeq(unittest.TestCase):
    def test_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-002-i3929-rmp-cloid-pair-seq/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'bodies.bin', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/base/Cargo.toml', 'harness/base/src/lib.rs', 'harness/s10/Cargo.toml', 'harness/s10/src/lib.rs', 'harness/s11/Cargo.toml', 'harness/s11/src/lib.rs', 'harness/src/main.rs', 'harness/vals/Cargo.toml', 'harness/vals/src/lib.rs', 'offline.log', 'records.json', 'verify.py'])
        for line in (PACKET / "MANIFEST.sha256").read_text().splitlines():
            digest, name = line.split(maxsplit=1)
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)

    def test_replay_and_controls(self):
        out = subprocess.run([sys.executable, str(PACKET / "verify.py")], capture_output=True, text=True, check=True).stdout
        self.assertIn(out.strip(), (PACKET / "offline.log").read_text())

    def test_windows_are_dependency_code(self):
        records = {r["start"]: r for r in json.loads((PACKET / "records.json").read_text())["records"]}
        mine = [w for w in load_registry(ROOT)["windows"] if w["source"]["path"].startswith(PACKET.relative_to(ROOT).as_posix() + "/")]
        self.assertTrue(mine)
        for w in mine:
            # Windows that replaced an automatic copy entry keep that entry's component.
            self.assertIn(w["component"], ("foundation", "risk", "dex-registry", "node-runtime"))
            self.assertEqual(w["dependency"], "vendored-crates")
            self.assertEqual(w["end"], records[w["start"]]["end"])


if __name__ == "__main__":
    unittest.main()
