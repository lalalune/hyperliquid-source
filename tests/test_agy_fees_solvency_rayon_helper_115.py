import hashlib
import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PKT = ROOT / "research/work-items/RE-004-node115-agy-fees-solvency-rayon-helper"
SHARD = ROOT / "research/byte-windows/agy-fees-solvency-rayon-helper.json"
REGISTRY = ROOT / "research/byte-windows.json"
TARGET = ROOT / "artifacts/node/115/hl-node"


class AgyFeesSolvencyRayonHelper3ebfdb0Test(unittest.TestCase):
    def test_manifest_and_lockfile(self) -> None:
        self.assertEqual({line.split(None, 1)[1].strip().lstrip("*") for line in (PKT / "MANIFEST.sha256").read_text().splitlines() if line.strip()}, {'Cargo.toml', 'Cargo.lock', 'hl_base/Cargo.toml', 'hl_base/src/lib.rs', 'src/main.rs', 'README.md', 'verify.py', 'bodies.bin', 'records.json'})
        for line in (PKT / "MANIFEST.sha256").read_text().splitlines():
            digest, rel = line.split(None, 1)
            self.assertEqual(hashlib.sha256((PKT / rel).read_bytes()).hexdigest(), digest, rel)
        lock = (PKT / "Cargo.lock").read_text()
        self.assertNotIn("registry+", lock)

    def test_registry_shard_pins_and_no_overlaps(self) -> None:
        shard = json.loads(SHARD.read_text())
        self.assertEqual(shard.get("schema_version"), 1)
        self.assertEqual(len(shard["windows"]), 1)
        win = shard["windows"][0]
        self.assertEqual(win["component"], "fees")
        self.assertNotIn("dependency", win)
        self.assertEqual(win["start"], 0x3EBFDB0)
        self.assertEqual(win["end"], 0x3EC0251)
        cur = win
        while cur["source"]["offset"] != 0 and "prior_candidate" in cur:
            self.assertEqual((cur["start"], cur["end"], cur["target_body_sha256"]), (cur["prior_candidate"]["start"], cur["prior_candidate"]["end"], cur["prior_candidate"]["target_body_sha256"]))
            cur = cur["prior_candidate"]
        self.assertEqual(cur["source"]["offset"], 0)
        self.assertEqual(cur["source"]["length"], 1185)
        reg = json.loads(REGISTRY.read_text())
        shard_rel = str(SHARD.relative_to(ROOT))
        self.assertIn(shard_rel, reg["shards"])
        bodies_rel = "research/work-items/RE-004-node115-agy-fees-solvency-rayon-helper/bodies.bin"
        records_rel = "research/work-items/RE-004-node115-agy-fees-solvency-rayon-helper/records.json"
        for rel in (bodies_rel, records_rel):
            self.assertEqual(reg["evidence_sha256"][rel], hashlib.sha256((ROOT / rel).read_bytes()).hexdigest())
        for sp in reg["shards"]:
            sd = json.loads((ROOT / sp).read_text())
            for w in sd.get("windows", []):
                if w.get("id") == win["id"] or w.get("target") != "node115":
                    continue
                self.assertTrue(w["end"] <= win["start"] or w["start"] >= win["end"], f"overlap with {w.get('id')}")
        for w in reg.get("windows", []):
            if w.get("id") == win["id"] or w.get("target") != "node115":
                continue
            self.assertTrue(w["end"] <= win["start"] or w["start"] >= win["end"], f"overlap with {w.get('id')}")

    @unittest.skipUnless(TARGET.is_file() and TARGET.stat().st_size > 1 << 20, "node #115 binary not present")
    def test_verify_against_binary_pure_stdlib(self) -> None:
        code = (
            "import sys, runpy; "
            "sys.modules['elftools'] = None; sys.modules['capstone'] = None; "
            "sys.argv = ['verify.py', '--check']; "
            f"runpy.run_path({str(PKT / 'verify.py')!r}, run_name='__main__')"
        )
        proc = subprocess.run([sys.executable, "-B", "-c", code], cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        out = json.loads(proc.stdout)
        self.assertEqual(out["status"], "PASS")
        self.assertEqual(out["fixed_diffs"], 0)
        self.assertEqual(out["fixed_bytes"], 1137)
        self.assertEqual(out["relocation_count"], 12)
        self.assertEqual(out["negative_controls"]["fixed_byte_flips_rejected"], 1137)
        self.assertEqual(out["negative_controls"]["reloc_drops_rejected"], 12)
        self.assertTrue(out["negative_controls"]["truncation_rejected"])


if __name__ == "__main__":
    unittest.main()
