"""RE-001-i3925-vaults-deposit-core-narrow: saved rebuild of the deposit core 0x44ae810 (narrows, not a match)."""
import hashlib
import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PACKET = ROOT / "research/work-items/RE-001-i3925-vaults-deposit-core-narrow"


class DepositCoreNarrow(unittest.TestCase):
    def test_manifest(self):
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (PACKET / "MANIFEST.sha256").read_text().splitlines() if line.strip()), ['README.md', 'bodies.bin', 'compare.py', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/base/Cargo.toml', 'harness/base/src/err.rs', 'harness/base/src/lib.rs', 'harness/bin/Cargo.toml', 'harness/bin/src/main.rs', 'harness/eq/Cargo.toml', 'harness/eq/src/lib.rs', 'locations.py', 'offline.log', 'rebuild.sh', 'steps.json', 'steps.sh'])
        for line in (PACKET / "MANIFEST.sha256").read_text().splitlines():
            digest, name = line.split("  ", 1)
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)

    def test_saved_body_against_node115(self):
        p = subprocess.run([sys.executable, "-B", str(PACKET / "compare.py"), "--saved"], cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertIn("target 2769 B 606 instructions; rebuild 2766 B 605 instructions; equal in sequence 605; with registers masked 605", p.stdout)

    def test_log_records_each_step_and_the_control(self):
        log = (PACKET / "offline.log").read_text()
        for line in ("equal in sequence 504; with registers masked 504",
                     "equal in sequence 605; with registers masked 605",
                     "verified 1 windows 2831 bytes 2552 raw-equal; 2551 one-bit changes rejected"):
            self.assertIn(line, log)
        names = [s["name"] for s in json.loads((PACKET / "steps.json").read_text())]
        for name in names:
            self.assertIn("step %d %s:" % (names.index(name) + 1, name), log)

    def test_no_window_registered(self):
        rel = PACKET.relative_to(ROOT).as_posix() + "/"
        for shard in sorted((ROOT / "research/byte-windows").glob("*.json")):
            self.assertNotIn(rel, shard.read_text(), shard.name)


if __name__ == "__main__":
    unittest.main()
