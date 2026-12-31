import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PKT = ROOT / "research/work-items/RE-006-node115-orderbook-twins-w6b"
SHARD = ROOT / "research/byte-windows/node115-orderbook-twins-w6b.json"
REG = ROOT / "research/byte-windows.json"

sys.path.insert(0, str(ROOT / "tools"))
import byte_progress as bp  # noqa: E402
import unwind_compare_115 as unwind_cmp  # noqa: E402
import unwind_registry  # noqa: E402


class OrderbookTwinsW6bTests(unittest.TestCase):
    def test_shard_and_registry_pins(self):
        shard = json.loads(SHARD.read_text(encoding="utf-8"))
        self.assertEqual(len(shard["windows"]), 3)
        self.assertEqual(
            [w["id"] for w in shard["windows"]],
            [
                "node115-i3915-orderbook-pair-emap-ref-22f6d50",
                "node115-i3915-orderbook-spot-twap-slice-wide-5a124d0",
                "node115-i3915-orderbook-spot-twap-slice-5a12b50",
            ],
        )
        for w in shard["windows"]:
            self.assertEqual(w["component"], "orderbook")
            self.assertEqual(w["target"], "node115")
            self.assertNotIn("dependency", w)

        reg = json.loads(REG.read_text(encoding="utf-8"))
        self.assertIn("research/byte-windows/node115-orderbook-twins-w6b.json", reg["shards"])
        for rel in (
            "research/byte-windows/node115-orderbook-twins-w6b.json",
            "research/work-items/RE-006-node115-orderbook-twins-w6b/bodies.bin",
            "research/work-items/RE-006-node115-orderbook-twins-w6b/census.json",
        ):
            self.assertIn(rel, reg["evidence_sha256"])

    def test_zero_non_relocation_diffs_and_unwind_parity(self):
        census = json.loads((PKT / "census.json").read_text(encoding="utf-8"))
        bodies = (PKT / "bodies.bin").read_bytes()
        target = unwind_cmp.load_target()
        self.assertEqual(len(census["records"]), 3)
        total_bytes = 0
        total_non_reloc = 0
        for rec in census["records"]:
            va, end = rec["start"], rec["end"]
            length = end - va
            total_bytes += length
            raw = target.body(va, length)
            cand = bodies[rec["source_offset"]:rec["source_offset"] + length]
            rel_fields = [
                dict(offset=r["offset"], width=r["width"], kind=r["kind"], addend=r["addend"])
                for r in rec["relocations"]
            ]
            stats = bp.compare(cand, raw, rel_fields)
            self.assertTrue(stats["relocation_qualified"], rec["role"])
            self.assertEqual(stats["non_relocation_difference_offsets"], [], rec["role"])
            total_non_reloc += stats["equal_non_relocation_bytes"]

        shard = json.loads(SHARD.read_text(encoding="utf-8"))
        for w in shard["windows"]:
            self.assertTrue(unwind_registry.validate_unwind_record(w["unwind"], w["start"], target), w["id"])
        self.assertEqual(total_bytes, 4468)
        self.assertEqual(total_non_reloc, 4180)

    def test_pure_std_lockfile(self):
        lock = (PKT / "harness/Cargo.lock").read_text(encoding="utf-8")
        self.assertNotIn("registry+", lock)

    def test_verify_script_and_negative_controls(self):
        r = subprocess.run(
            [sys.executable, "-B", str(PKT / "verify.py"), "--self-test"],
            cwd=ROOT,
            capture_output=True,
            text=True,
        )
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("self-test negative controls passed", r.stdout)
        self.assertIn("OK:", r.stdout)


if __name__ == "__main__":
    unittest.main()
