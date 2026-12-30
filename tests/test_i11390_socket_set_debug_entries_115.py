"""RE-002-i11390-socket-set-debug-entries: saved bodies, reference checks and registration against node #115."""
import hashlib
import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PACKET = ROOT / "research/work-items/RE-002-i11390-socket-set-debug-entries"
SCRIPT = ROOT / "research/work-items/RE-001-i11390-p03-ipv4-set-debug-entries/packet.py"


class SocketSetDebugEntries(unittest.TestCase):
    def test_saved_windows_and_one_bit_controls(self):
        p = subprocess.run([sys.executable, "-B", str(SCRIPT), "--packet", str(PACKET), "--verify"], cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        self.assertIn("verified 1 windows 727 bytes 647 raw-equal; 647 one-bit changes rejected", p.stdout)

    def test_registered_windows_are_the_packet_windows(self):
        plan = json.loads((PACKET / "plan.json").read_text())
        shard = json.loads((ROOT / plan["shard"]).read_text())
        doc = json.loads((PACKET / "census.json").read_text())
        key = lambda w: (w["start"], w["end"], w["component"], w["dependency"])
        self.assertEqual(sorted(map(key, shard["windows"])), sorted(map(key, doc["windows"])))

    def test_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*").removeprefix("./") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-002-i11390-socket-set-debug-entries/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip() and not line.strip().startswith("#")), ['README.md', 'bodies.bin', 'build.sh', 'census.json', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/src/main.rs', 'offline.log', 'plan.json'])
        for line in (PACKET / "MANIFEST.sha256").read_text().splitlines():
            digest, name = line.split("  ", 1)
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)


if __name__ == "__main__":
    unittest.main()
