"""RE-010-i11390-phantom-ring-clones: saved bodies, reference checks and registration against node #115."""
import hashlib
import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PACKET = ROOT / "research/work-items/RE-010-i11390-phantom-ring-clones"
SCRIPT = ROOT / "research/work-items/RE-001-i11390-p03-ipv4-set-debug-entries/packet.py"


class PhantomRingClones(unittest.TestCase):
    def test_saved_windows_and_one_bit_controls(self):
        p = subprocess.run([sys.executable, "-B", str(SCRIPT), "--packet", str(PACKET), "--verify"], cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        self.assertIn("verified 11 windows 11598 bytes 11126 raw-equal; 11058 one-bit changes rejected", p.stdout)

    def test_callees_with_another_body_are_the_listed_ones(self):
        """The README names every compiled callee that the node has with another body."""
        doc = json.loads((PACKET / "census.json").read_text())
        differs = {}
        for w in doc["windows"]:
            for r in w["references"]:
                if "differs" in r["verdict"]:
                    differs.setdefault(w["start"], set()).add(r["destination"])
        self.assertEqual(differs, {0x561E9F0: {0x58495E0, 0x582E850}, 0x50F6480: {0x58495E0, 0x582E850},
                                   0x50F42E0: {0x5102DB0, 0x583DF00, 0x50F10E0}, 0x583F080: {0x50F8A80, 0x561DE40, 0x57D7F90}})

    def test_registered_windows_are_the_packet_windows(self):
        plan = json.loads((PACKET / "plan.json").read_text())
        shard = json.loads((ROOT / plan["shard"]).read_text())
        doc = json.loads((PACKET / "census.json").read_text())
        key = lambda w: (w["start"], w["end"], w["component"], w.get("dependency"))
        self.assertEqual(sorted(map(key, shard["windows"])), sorted(map(key, doc["windows"])))

    def test_manifest(self):
        self.assertEqual({line.split(None, 1)[1].strip().lstrip("*") for line in (PACKET / "MANIFEST.sha256").read_text().splitlines() if line.strip()}, {'README.md', 'bodies.bin', 'build.sh', 'census.json', 'harness/ring208.rs', 'harness/tiers.rs', 'harness/untriggered.rs', 'harness/votes.rs', 'harness/wire.rs', 'offline.log', 'plan.json'})
        for line in (PACKET / "MANIFEST.sha256").read_text().splitlines():
            digest, name = line.split("  ", 1)
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)


if __name__ == "__main__":
    unittest.main()
