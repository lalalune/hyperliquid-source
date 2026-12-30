"""RE-010-node115-action-wire-open-readers: two open readers of node #115 keep their true distance and claim no match."""
from hashlib import sha256
import json
from pathlib import Path
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
P = ROOT / "research/work-items/RE-010-node115-action-wire-open-readers"


class OpenReaders(unittest.TestCase):
    def test_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*").removeprefix("./") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-010-node115-action-wire-open-readers/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip() and not line.strip().startswith("#")), ['README.md', 'bodies.bin', 'cases.json', 'compare.py', 'gas/build.sh', 'gas/harness/Cargo.lock', 'gas/harness/Cargo.toml', 'gas/harness/b/Cargo.toml', 'gas/harness/b/src/main.rs', 'gas/harness/l/Cargo.toml', 'gas/harness/l/src/lib.rs', 'gas/harness/l/src/v0.rs', 'multisig/bindings.json', 'multisig/build.sh', 'multisig/helpers.bin', 'multisig/main.rs', 'multisig/matched.log', 'multisig/matched.py', 'multisig/missing.json', 'multisig/missing.log', 'multisig/missing.py', 'multisig/trace.log', 'multisig/trace.py', 'offline.log', 'results.json'])
        lines = [line.split("  ", 1) for line in (P / "MANIFEST.sha256").read_text().splitlines()]
        self.assertEqual({n for _, n in lines}, {str(f.relative_to(P)) for f in P.rglob("*") if f.is_file() and "__pycache__" not in f.parts} - {"MANIFEST.sha256"})
        for digest, name in lines:
            self.assertEqual(sha256((P / name).read_bytes()).hexdigest(), digest, name)

    def test_nothing_is_called_a_match(self):
        rows = json.loads((P / "results.json").read_text())
        self.assertEqual([(r["start"], r["bytes"], r["differing"]) for r in rows], [("0x46c6460", 743, 24), ("0x20f00b0", 4570, 70)])
        for name in ("Neither function is a match", "No window is registered"):
            self.assertIn(name, (P / "README.md").read_text())

    def test_distances_and_controls(self):
        p = subprocess.run([sys.executable, "-B", str(P / "compare.py"), "--check"], cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        self.assertTrue((P / "offline.log").read_text().endswith(p.stdout))


if __name__ == "__main__":
    unittest.main()
