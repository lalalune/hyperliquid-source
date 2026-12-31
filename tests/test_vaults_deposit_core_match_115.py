"""RE-001-i3925-vaults-deposit-core-match: compiled match of the deposit core 0x44ae810 against node 115."""
import hashlib
import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PACKET = ROOT / "research/work-items/RE-001-i3925-vaults-deposit-core-match"


class DepositCoreMatch(unittest.TestCase):
    def test_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*").removeprefix("./") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-001-i3925-vaults-deposit-core-match/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip() and not line.strip().startswith("#")), ['README.md', 'bodies.bin', 'census.json', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/base/Cargo.toml', 'harness/base/src/err.rs', 'harness/base/src/lib.rs', 'harness/bin/Cargo.toml', 'harness/bin/src/main.rs', 'harness/eq/Cargo.toml', 'harness/eq/src/lib.rs', 'offline.log', 'packet.py', 'plan.json', 'rebuild.sh', 'steps.json'])
        for line in (PACKET / "MANIFEST.sha256").read_text().splitlines():
            digest, name = line.split("  ", 1)
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)

    def test_saved_window_matches_outside_relocations(self):
        p = subprocess.run([sys.executable, "-B", str(PACKET / "packet.py"), "--verify"], cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        self.assertIn("verified 1 windows 2769 bytes 2576 raw-equal; 2573 one-bit changes rejected", p.stdout)

    def test_registered_window_is_the_packet_window(self):
        shard = json.loads((ROOT / "research/byte-windows/vaults-lead.json").read_text())
        mine = [w for w in shard["windows"] if (w.get("prior_candidate") or w)["evidence"] == PACKET.relative_to(ROOT).as_posix() + "/census.json"]
        self.assertEqual([(w["id"], w["start"], w["end"], w["component"]) for w in mine],
                         [("node115-i3925-vaults-44ae810", 0x44AE810, 0x44AF2E1, "vaults")])
        self.assertNotIn("comparison_mode", mine[0])

    def test_log_records_the_rebuild_and_the_control(self):
        log = (PACKET / "offline.log").read_text()
        self.assertIn("rebuild gives the same 1 bodies", log)
        self.assertIn("equal in sequence 606; with registers masked 606", log)
        self.assertIn("verified 1 windows 2831 bytes 2552 raw-equal; 2551 one-bit changes rejected", log)


if __name__ == "__main__":
    unittest.main()
