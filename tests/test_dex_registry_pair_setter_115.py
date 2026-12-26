"""Pair setter 0x2bf2a60 / 0x54cf1b0 and Vec collect 0x234d370 / 0x5b97860 in node 115 (issue 3920)."""
import hashlib
import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tests"))
from replaced_rows import packet_rows  # noqa: E402

PACKET = ROOT / "research/work-items/RE-007-i3920-dex-pair-target-collect"


class PairSetter(unittest.TestCase):
    def test_manifest(self):
        self.assertEqual({line.split(None, 1)[1].strip().lstrip("*") for line in (PACKET / "MANIFEST.sha256").read_text().splitlines() if line.strip()}, {'README.md', 'build.py', 'asmdiff.py', 'plan.json', 'census.json', 'bodies.bin', 'offline.log', 'harness/Cargo.toml', 'harness/Cargo.lock', 'harness/l/Cargo.toml', 'harness/l/src/lib.rs', 'harness/l/src/l1map.rs', 'harness/b/Cargo.toml', 'harness/b/src/main.rs'})
        for line in (PACKET / "MANIFEST.sha256").read_text().splitlines():
            want, name = line.split("  ", 1)
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), want, name)

    def test_stored_windows(self):
        run = subprocess.run([sys.executable, "-B", str(PACKET / "build.py"), "--verify"], cwd=ROOT,
                             capture_output=True, text=True)
        self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
        self.assertIn("4 windows 3000 bytes 2763 raw-equal", run.stdout)
        self.assertIn("0x234d370 975 foundation 945 qualified", run.stdout)
        self.assertIn("0x5b97860 975 foundation 948 qualified", run.stdout)
        self.assertIn("0x2bf2a60 525 dex-registry 434 differs", run.stdout)
        self.assertIn("0x54cf1b0 525 dex-registry 436 differs", run.stdout)

    def test_registered_once(self):
        plan = json.loads((PACKET / "plan.json").read_text())
        rows = json.loads((ROOT / "research/byte-windows" / plan["shard"]).read_text())["windows"]
        stored = json.loads((PACKET / "census.json").read_text())["windows"]
        # The two setter copies differ here; RE-007-node115-dex-registry-set-price-pair registers
        # relocation-qualified rebuilds of the same extents, so only the collect copies stay in this shard.
        superseded = {0x2bf2a60, 0x54cf1b0}
        self.assertEqual([(w["start"], w["end"]) for w in rows],
                         [(w["start"], w["end"]) for w in stored if w["start"] not in superseded])
        self.assertEqual({w["start"]: w.get("dependency") for w in rows},
                         {0x234d370: "rust-alloc", 0x5b97860: "rust-alloc"})
        reg = [w for f in (ROOT / "research/byte-windows").glob("*.json")
               for w in json.loads(f.read_text())["windows"] if w.get("target") == "node115"]
        for start in superseded:
            hits = [w for w in reg if w["start"] == start]
            self.assertEqual(len(hits), 1, hex(start))
            packet = "RE-007-node115-dex-registry-set-price-pair"
            original, = packet_rows(ROOT, hits, packet)
            self.assertEqual(original["start"], start)
            self.assertIn(packet, original["evidence"])


if __name__ == "__main__":
    unittest.main()
