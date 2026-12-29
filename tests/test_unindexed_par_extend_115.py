"""RE-001-node115-unindexed-par-extend: saved bodies, reference checks and registration against node #115."""
import hashlib
import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PACKET = ROOT / "research/work-items/RE-001-node115-unindexed-par-extend"
SCRIPT = ROOT / "research/work-items/RE-001-i11390-p03-ipv4-set-debug-entries/packet.py"


class UnindexedParExtend(unittest.TestCase):
    def test_saved_windows_and_one_bit_controls(self):
        p = subprocess.run([sys.executable, "-B", str(SCRIPT), "--packet", str(PACKET), "--verify"], cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        self.assertIn("verified 3 windows 2303 bytes 2136 raw-equal", p.stdout)

    def test_registered_windows_are_the_packet_windows(self):
        plan = json.loads((PACKET / "plan.json").read_text())
        shard = json.loads((ROOT / plan["shard"]).read_text())
        doc = json.loads((PACKET / "census.json").read_text())
        key = lambda w: (w["start"], w["end"], w["component"], w["dependency"])
        self.assertEqual(sorted(map(key, shard["windows"])), sorted(map(key, doc["windows"])))

    def test_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-001-node115-unindexed-par-extend/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'bodies.bin', 'build.sh', 'census.json', 'offline.log', 'plan.json', 'probe/Cargo.lock', 'probe/Cargo.toml', 'probe/src/main.rs', 'probe/variants/rows24.rs', 'variants.log'])
        for line in (PACKET / "MANIFEST.sha256").read_text().splitlines():
            digest, name = line.split("  ", 1)
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)


if __name__ == "__main__":
    unittest.main()
