"""RE-010-i11390-state-part-clones: saved bodies, reference checks and registration against node #115."""
import hashlib
import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PACKET = ROOT / "research/work-items/RE-010-i11390-state-part-clones"
SCRIPT = ROOT / "research/work-items/RE-001-i11390-p03-ipv4-set-debug-entries/packet.py"


class StatePartClones(unittest.TestCase):
    def test_saved_windows_and_one_bit_controls(self):
        p = subprocess.run([sys.executable, "-B", str(SCRIPT), "--packet", str(PACKET), "--verify"], cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        self.assertIn("verified 9 windows 11709 bytes 10987 raw-equal; 10921 one-bit changes rejected", p.stdout)

    def test_map_operations(self):
        """All map operations of the fee, block and policy functions are equal functions; 15 of 40 in the oracle clones are stand-ins."""
        doc = json.loads((PACKET / "census.json").read_text())
        count = {False: [0, 0], True: [0, 0]}
        for w in doc["windows"]:
            for r in w["references"]:
                if "clone_subtree" in r["symbol"] or "VecDeque" in r["symbol"]:
                    count[w["component"] == "risk"][r["verdict"] == "function equal"] += 1
        self.assertEqual(count, {False: [0, 14], True: [15, 25]})

    def test_registered_windows_are_the_packet_windows(self):
        plan = json.loads((PACKET / "plan.json").read_text())
        shard = json.loads((ROOT / plan["shard"]).read_text())
        doc = json.loads((PACKET / "census.json").read_text())
        key = lambda w: (w["start"], w["end"], w["component"], w.get("dependency"))
        self.assertEqual(sorted(map(key, shard["windows"]), key=str), sorted(map(key, doc["windows"]), key=str))

    def test_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*").removeprefix("./") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-010-i11390-state-part-clones/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'bodies.bin', 'build.sh', 'census.json', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/b.sh', 'harness/src/main.rs', 'offline.log', 'plan.json'])
        for line in (PACKET / "MANIFEST.sha256").read_text().splitlines():
            digest, name = line.split("  ", 1)
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)


if __name__ == "__main__":
    unittest.main()
