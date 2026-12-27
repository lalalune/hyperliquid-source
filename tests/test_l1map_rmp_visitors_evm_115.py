"""MessagePack L1Map visitors over the EVM harness types with the prealloc helper, node #115 (issue 3906)."""
import hashlib
import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-001-node115-l1map-rmp-visitors-evm"


class L1MapRmpVisitorsEvm(unittest.TestCase):
    def test_manifest(self):
        entries = []
        for line in (PACKET / "MANIFEST.sha256").read_text().splitlines():
            if not line.strip():
                continue
            want, name = line.split("  ", 1)
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), want, name)
            entries.append(name)
        # The exact entry list, so a dropped line replaced by a duplicate cannot pass.
        self.assertEqual(
            sorted(entries),
            ['README.md', 'bodies.bin', 'census.json', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/b/Cargo.toml', 'harness/b/src/main.rs', 'harness/l/Cargo.toml', 'harness/l/src/lib.rs', 'harness/l/src/node.rs', 'harness/l/src/prealloc.rs', 'harness/l/src/state.rs', 'harness/p/Cargo.toml', 'harness/p/src/lib.rs', 'harness/u/Cargo.toml', 'harness/u/src/lib.rs', 'offline.log', 'plan.json', 'visitors.py'],
        )
        self.assertEqual(len(entries), 19)

    def test_stored_windows(self):
        run = subprocess.run([sys.executable, "-B", str(PACKET / "visitors.py"), "--verify"], cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
        self.assertIn("3 windows 2633 bytes 2479 raw-equal 3 bodies 0 with all callee sizes equal", run.stdout)

    def test_registered_once(self):
        plan = json.loads((PACKET / "plan.json").read_text())
        rows = json.loads((ROOT / "research/byte-windows" / plan["shard"]).read_text())["windows"]
        stored = json.loads((PACKET / "census.json").read_text())["windows"]
        self.assertEqual([(w["start"], w["end"]) for w in rows], [(w["start"], w["end"]) for w in stored])
        self.assertEqual({w["component"] for w in rows}, {"foundation"})


if __name__ == "__main__":
    unittest.main()
