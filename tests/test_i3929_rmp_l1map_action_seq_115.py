"""Replay of RE-002-i3929-rmp-l1map-action-seq (node 115, issue 3929)."""
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-002-i3929-rmp-l1map-action-seq"
sys.path.insert(0, str(ROOT / "tools"))
from byte_progress import load_registry  # noqa: E402


class RmpL1MapActionSeq(unittest.TestCase):
    def test_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-002-i3929-rmp-l1map-action-seq/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'bodies.bin', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/src/main.rs', 'harness/vg/Cargo.toml', 'harness/vg/src/lib.rs', 'iterator.rs', 'offline.log', 'records.json', 'scalar_kind.rs', 'verify.py'])
        for line in (PACKET / "MANIFEST.sha256").read_text().splitlines():
            digest, name = line.split(maxsplit=1)
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)

    def test_replay_and_controls(self):
        out = subprocess.run([sys.executable, str(PACKET / "verify.py")], capture_output=True, text=True, check=True).stdout
        self.assertIn(out.strip(), (PACKET / "offline.log").read_text())

    def test_windows(self):
        """A replaced automatic copy entry keeps its component; new windows are foundation."""
        records = {r["start"]: r for r in json.loads((PACKET / "records.json").read_text())["records"]}
        prefix = PACKET.relative_to(ROOT).as_posix() + "/"
        mine = [w for w in load_registry(ROOT)["windows"] if w["source"]["path"].startswith(prefix)]
        self.assertTrue(mine)
        for w in mine:
            self.assertEqual(w["end"], records[w["start"]]["end"])
            self.assertEqual(w["dependency"], "vendored-crates")
            expected = w["prior_candidate"]["component"] if "prior_candidate" in w else "foundation"
            self.assertEqual(w["component"], expected)

    def test_iterator_replaces_either(self):
        source = (ROOT / "src/node115-alt-trading-action-serialize/src/types.rs").read_text()
        self.assertEqual(source.count("/// One of two iterators over the same items."), 1)
        self.assertIn("In::Ring(rows) => match rows.next()", (PACKET / "iterator.rs").read_text())


if __name__ == "__main__":
    unittest.main()
