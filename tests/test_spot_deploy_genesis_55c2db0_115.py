"""Offline checks of RE-004-node115-spot-deploy-genesis-55c2db0 (#3908)."""
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-004-node115-spot-deploy-genesis-55c2db0"
SHARD = ROOT / "research/byte-windows/fp-orderbook-p03.json"


class SpotDeployGenesisTest(unittest.TestCase):
    def test_manifest_covers_the_packet(self):
        rows = [line.split(None, 1) for line in (PACKET / "MANIFEST.sha256").read_text().splitlines()]
        for digest, name in rows:
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)
        files = {str(p.relative_to(PACKET)) for p in PACKET.rglob("*") if p.is_file() and "__pycache__" not in p.parts}
        self.assertEqual({name for _, name in rows}, files - {"MANIFEST.sha256"})
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*").removeprefix("./") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-004-node115-spot-deploy-genesis-55c2db0/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'bodies.bin', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/books/src/books.rs', 'harness/deps/lib.rs', 'harness/jemalloc.rs', 'harness/l1/src/err.rs', 'harness/l1/src/genesis.rs', 'harness/l1/src/lib.rs', 'harness/l1/src/rows.rs', 'harness/l1/src/small_map.rs', 'harness/l1/src/spot_meta.rs', 'harness/l1/src/state.rs', 'harness/top.rs', 'offline.log', 'rebuild_match.py', 'records.json', 'verify.py'])

    def test_recorded_body_and_negative_controls(self):
        run = subprocess.run([sys.executable, "-B", str(PACKET / "verify.py"), "--self-test"],
                             cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
        self.assertIn("9 negative controls rejected", run.stdout)
        self.assertIn("rejected: flipped body byte (bytes differ outside relocations)", run.stdout)
        self.assertIn("constants compared: 7", run.stdout)
        self.assertIn("PASS: 1 FDEs, 2246 B compared, 2133 raw-equal, 140 relocation bytes, 0 other differences", run.stdout)

    def test_registered_window(self):
        record, = json.loads((PACKET / "records.json").read_text())["records"]
        w, = [w for w in json.loads(SHARD.read_text())["windows"] if w["start"] < record["end"] and w["end"] > record["start"]]
        self.assertEqual((w["id"], w["start"], w["end"], w["component"]),
                         ("node115-fp-orderbook-p03-spot-deploy-genesis-55c2db0", 0x55C2DB0, 0x55C3676, "assets"))
        self.assertNotIn("comparison_mode", w)
        self.assertNotIn("unmatched", w["label"])
        self.assertEqual(w.get("prior_candidate", w)["source"]["body_sha256"], record["source_body_sha256"])
        self.assertEqual(w["target_body_sha256"], record["target_sha256"])


if __name__ == "__main__":
    unittest.main()
