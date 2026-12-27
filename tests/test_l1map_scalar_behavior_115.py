"""Replay scalar L1Map mutation results and ordered rows on the pinned #115 image."""
import hashlib
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-001-node115-l1map-scalar-removal/behavior"


class ScalarBehavior(unittest.TestCase):
    def test_target_and_rust(self):
        expected = (PACKET / "observed.txt").read_bytes()
        self.assertEqual(len(expected.splitlines()), 512)
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp)
            trace = subprocess.check_output(
                [sys.executable, str(PACKET / "replay.py"), tmp], cwd=ROOT
            )
            self.assertEqual(trace, (PACKET / "trace.txt").read_bytes())
            self.assertEqual(trace.count(b"mutation "), 10)
            self.assertEqual((out / "observed").read_bytes(), expected)
            data = (out / "input").read_bytes()
            self.assertEqual(len(data.splitlines()), 512)
            # Keep representation and input rows independent. A miss in a
            # 31-row tree demotes before insertion even though it ends at 32.
            pairs = {}
            for case, result in zip(data.splitlines(), expected.splitlines(), strict=True):
                op, n, cap, head, key, _, *rows = case.split()
                if n in (b"31", b"32", b"33") and key == b"0" and rows[0] == b"1":
                    pairs[op, n, cap] = (rows, result.split())
            for op in (b"I", b"R"):
                for n in (b"31", b"32", b"33"):
                    left, ring = pairs[op, n, b"48"]
                    right, tree = pairs[op, n, b"0"]
                    self.assertEqual(left, right)
                    self.assertEqual(ring[:2], [b"-", b"S"])
                    self.assertEqual(tree[:2], [b"-", b"S" if n == b"31" else b"L"])
                    self.assertEqual(ring[2:], tree[2:])
            for level in (0, 3):
                exe = out / "probe"
                subprocess.run([
                    "rustc", "+1.95.0", "--edition=2024", "--target",
                    "x86_64-unknown-linux-gnu", "-Coverflow-checks=yes",
                    f"-Copt-level={level}", str(PACKET / "probe.rs"), "-o", str(exe),
                ], cwd=ROOT, check=True)
                result = subprocess.check_output([str(exe)], input=data)
                self.assertEqual(result, expected, f"opt-level={level}")

    def test_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-001-node115-l1map-scalar-removal/behavior/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'observed.txt', 'offline.log', 'probe.rs', 'replay.py', 'trace.txt'])
        for entry in (PACKET / "MANIFEST.sha256").read_text().splitlines():
            digest, filename = entry.split()
            self.assertEqual(hashlib.sha256((PACKET / filename).read_bytes()).hexdigest(), digest)


if __name__ == "__main__":
    unittest.main()
