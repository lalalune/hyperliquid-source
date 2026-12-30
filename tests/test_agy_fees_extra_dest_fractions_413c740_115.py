import hashlib
import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PKT = ROOT / "research/work-items/RE-004-node115-agy-fees-extra-dest-fractions-413c740"
SHARD = ROOT / "research/byte-windows/agy-fees-extra-dest-fractions-413c740.json"
REGISTRY = ROOT / "research/byte-windows.json"
TARGET = ROOT / "artifacts/node/115/hl-node"


class AgyFeesExtraDestFractions413c740Test(unittest.TestCase):
    def test_manifest_and_lockfile(self) -> None:
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*").removeprefix("./") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-004-node115-agy-fees-extra-dest-fractions-413c740/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip() and not line.strip().startswith("#")), ['README.md', 'bodies.bin', 'harness/Cargo.lock', 'harness/bin/Cargo.toml', 'harness/bin/src/alloc_shim.rs', 'harness/bin/src/main.rs', 'offline.log', 'records.json', 'verify.py'])
        for line in (PKT / "MANIFEST.sha256").read_text().splitlines():
            digest, rel = line.split(None, 1)
            self.assertEqual(hashlib.sha256((PKT / rel).read_bytes()).hexdigest(), digest, rel)
        lock = (PKT / "harness/Cargo.lock").read_text()
        self.assertNotIn("registry+", lock)

    def test_registry_shard_and_pins(self) -> None:
        shard = json.loads(SHARD.read_text())
        self.assertEqual(shard.get("schema_version"), 1)
        self.assertEqual(len(shard["windows"]), 1)
        win = shard["windows"][0]
        self.assertEqual(win["component"], "fees")
        self.assertNotIn("dependency", win)
        self.assertEqual(win["start"], 0x413C740)
        self.assertEqual(win["end"], 0x413CCD5)
        reg = json.loads(REGISTRY.read_text())
        self.assertIn(str(SHARD.relative_to(ROOT)), reg["shards"])
        for rel in (
            "research/work-items/RE-004-node115-agy-fees-extra-dest-fractions-413c740/bodies.bin",
            "research/work-items/RE-004-node115-agy-fees-extra-dest-fractions-413c740/records.json",
        ):
            self.assertEqual(reg["evidence_sha256"][rel], hashlib.sha256((ROOT / rel).read_bytes()).hexdigest())

    @unittest.skipUnless(TARGET.is_file() and TARGET.stat().st_size > 1 << 20, "node #115 binary not present")
    def test_verify_against_binary(self) -> None:
        proc = subprocess.run([sys.executable, "-B", str(PKT / "verify.py"), "--check"], cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        out = json.loads(proc.stdout)
        self.assertEqual(out["status"], "PASS")
        self.assertEqual(out["fixed_diffs"], 0)
        self.assertEqual(out["fixed_bytes"], 1345)
        self.assertEqual(out["relocation_count"], 21)
        self.assertEqual(out["negative_controls"]["fixed_byte_flips_rejected"], 1345)
        self.assertEqual(out["negative_controls"]["reloc_drops_rejected"], 21)


if __name__ == "__main__":
    unittest.main()
