"""RE-001-i3925-vaults-distribute-match: compiled match of the vault distribution 0x44a97b0 against node 115."""
import hashlib
import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PACKET = ROOT / "research/work-items/RE-001-i3925-vaults-distribute-match"


class DistributeMatch(unittest.TestCase):
    def test_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-001-i3925-vaults-distribute-match/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'bodies.bin', 'census.json', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/base/Cargo.toml', 'harness/base/src/amounts.rs', 'harness/base/src/err.rs', 'harness/base/src/l1_map/entry.rs', 'harness/base/src/l1_map/mod.rs', 'harness/base/src/lib.rs', 'harness/bin/Cargo.toml', 'harness/bin/src/main.rs', 'harness/dist/Cargo.toml', 'harness/dist/src/lib.rs', 'harness/eq/Cargo.toml', 'harness/eq/src/lib.rs', 'offline.log', 'packet.py', 'plan.json', 'rebuild.sh'])
        for line in (PACKET / "MANIFEST.sha256").read_text().splitlines():
            digest, name = line.split("  ", 1)
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)

    def test_saved_window_matches_outside_relocations(self):
        p = subprocess.run([sys.executable, "-B", str(PACKET / "packet.py"), "--verify"], cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        self.assertIn("verified 1 windows 5520 bytes 5068 raw-equal; 5064 one-bit changes rejected", p.stdout)

    def test_registered_window_is_the_packet_window(self):
        shard = json.loads((ROOT / "research/byte-windows/vaults-lead.json").read_text())
        ev = PACKET.relative_to(ROOT).as_posix() + "/census.json"
        mine = []
        for w in shard["windows"]:
            cur = w
            while cur:
                if cur.get("evidence") == ev:
                    mine.append(w)
                    break
                cur = cur.get("prior_candidate")
        self.assertEqual([(w["id"], w["start"], w["end"], w["component"]) for w in mine],
                         [("node115-i3925-vaults-44a97b0", 0x44A97B0, 0x44AAD40, "vaults")])
        self.assertNotIn("comparison_mode", mine[0])

    def test_log_records_the_rebuild_and_the_controls(self):
        log = (PACKET / "offline.log").read_text()
        self.assertEqual(log.count("rebuild gives the same 1 bodies"), 3)
        self.assertIn("verified 1 windows 2769 bytes 2576 raw-equal; 2573 one-bit changes rejected", log)
        self.assertIn("verified 1 windows 2831 bytes 2552 raw-equal; 2551 one-bit changes rejected", log)


if __name__ == "__main__":
    unittest.main()
