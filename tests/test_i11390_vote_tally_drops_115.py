"""RE-002-i11390-vote-tally-drops: saved bodies, reference checks and registration against node #115."""
import hashlib
import json
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PACKET = ROOT / "research/work-items/RE-002-i11390-vote-tally-drops"
SCRIPT = ROOT / "research/work-items/RE-001-i11390-p03-ipv4-set-debug-entries/packet.py"


def verify(packet):
    return subprocess.run([sys.executable, "-B", str(SCRIPT), "--packet", str(packet), "--verify"], cwd=ROOT, capture_output=True, text=True)


class VoteTallyDrops(unittest.TestCase):
    def test_saved_windows_and_one_bit_controls(self):
        p = verify(PACKET)
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        self.assertIn("verified 4 windows 7872 bytes 7662 raw-equal; 7648 one-bit changes rejected", p.stdout)

    def test_changed_addend_is_rejected_without_a_build(self):
        doc = json.loads((PACKET / "census.json").read_text())
        direct = next(i for i, r in enumerate(doc["windows"][0]["references"]) if not r["verdict"].startswith("got "))
        doc["windows"][0]["relocations"][direct]["addend"] = -8
        with tempfile.TemporaryDirectory() as tmp:
            for name in ("bodies.bin", "plan.json"):
                shutil.copy(PACKET / name, tmp)
            (Path(tmp) / "census.json").write_text(json.dumps(doc))
            p = verify(tmp)
        self.assertNotEqual(p.returncode, 0)
        self.assertIn("'addend', '0x2435b10'", p.stderr)

    def test_callee_with_another_body_is_the_key_drop(self):
        doc = json.loads((PACKET / "census.json").read_text())
        differs = {w["start"]: {r["destination"] for r in w["references"] if "differs" in r["verdict"]} for w in doc["windows"]}
        self.assertEqual(differs, {0x2435B10: {0x24385A0}, 0x247FD40: {0x24385A0}, 0x51C01A0: {0x51C4790}, 0x5253790: {0x51C4790}})

    def test_registered_windows_are_the_packet_windows(self):
        plan = json.loads((PACKET / "plan.json").read_text())
        shard = json.loads((ROOT / plan["shard"]).read_text())
        doc = json.loads((PACKET / "census.json").read_text())
        key = lambda w: (w["start"], w["end"], w["component"], w.get("dependency"))
        self.assertEqual(sorted(map(key, shard["windows"])), sorted(map(key, doc["windows"])))

    def test_manifest(self):
        self.assertEqual({line.split("  ", 1)[1] for line in (PACKET / "MANIFEST.sha256").read_text().splitlines() if line.strip()}, {'README.md', 'bodies.bin', 'build.sh', 'census.json', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/src/bin/keep.rs', 'harness/src/lib.rs', 'offline.log', 'plan.json'})
        for line in (PACKET / "MANIFEST.sha256").read_text().splitlines():
            digest, name = line.split("  ", 1)
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)


if __name__ == "__main__":
    unittest.main()
