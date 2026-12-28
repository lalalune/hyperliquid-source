"""Verify the RE-002-i3906-u128-vec-vec-opt packet against node 115 (alloy-serde u128_vec_vec_opt)."""
import hashlib
import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PKT = ROOT / "research/work-items/RE-002-i3906-u128-vec-vec-opt"
SHARD = ROOT / "research/byte-windows/i3906-u128-vec-vec-opt.json"
STARTS = [0x23523D0, 0x2666ED0]


class TestU128VecVecOpt(unittest.TestCase):
    def test_census_verify_and_corruption_controls(self):
        proc = subprocess.run([sys.executable, str(PKT / "census.py"), "--verify"], cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertIn("verified 2 windows 740 bytes 673 raw-equal", proc.stdout)

    def test_manifest_and_shard(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-002-i3906-u128-vec-vec-opt/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'bodies.bin', 'build.sh', 'callees.py', 'census.json', 'census.py', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/src/main.rs', 'offline.log', 'plan.json'])
        for line in (PKT / "MANIFEST.sha256").read_text(encoding="utf-8").splitlines():
            digest, name = line.split("  ", 1)
            self.assertEqual(hashlib.sha256((PKT / name).read_bytes()).hexdigest(), digest, name)
        shard = json.loads(SHARD.read_text(encoding="utf-8"))
        doc = json.loads((PKT / "census.json").read_text(encoding="utf-8"))
        self.assertEqual([w["start"] for w in shard["windows"]], STARTS)
        self.assertEqual([w["start"] for w in doc["windows"]], STARTS)
        self.assertEqual([w["end"] for w in shard["windows"]], [0x23525A9, 0x2666FDB])
        self.assertEqual([(w["component"], w["dependency"]) for w in shard["windows"]],
                         [("foundation", "rust-core"), ("foundation", "vendored-crates")])

    def test_only_the_serializer_and_its_collect_are_credited(self):
        doc = json.loads((PKT / "census.json").read_text(encoding="utf-8"))
        names = [w["symbol"].rsplit("::h", 1)[0] for w in doc["windows"]]
        self.assertEqual(names, ["<alloc::vec::Vec<T> as alloc::vec::spec_from_iter::SpecFromIter<T,I>>::from_iter",
                                 "u128_vec_vec_opt::u128_vec_vec_opt::serialize"])


if __name__ == "__main__":
    unittest.main()
