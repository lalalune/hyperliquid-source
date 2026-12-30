"""RE-012 packet: Node #115 node-runtime Batch 1 (quorum policies & home-node signer lookup)."""
import hashlib
import importlib.util
import json
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-012-node115-agy-runtime-batch1"
SPEC = importlib.util.spec_from_file_location("agy_runtime_batch1_verify", PACKET / "verify.py")
VERIFY = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(VERIFY)


class AgyRuntimeBatch1Tests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.functions = json.loads((PACKET / "functions.json").read_text())
        cls.stored = json.loads((PACKET / "records.json").read_text())["records"]
        cls.blob = (PACKET / "bodies.bin").read_bytes()
        _, cls.fresh, cls.target = VERIFY.derive(cls.functions, cls.blob, None)

    def test_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*").removeprefix("./") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-012-node115-agy-runtime-batch1/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip() and not line.strip().startswith("#")), ['README.md', 'bodies.bin', 'functions.json', 'model/Cargo.lock', 'model/Cargo.toml', 'model/src/lib.rs', 'offline.log', 'records.json', 'verify.py'])
        for line in (PACKET / "MANIFEST.sha256").read_text().splitlines():
            expected, name = line.split(None, 1)
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), expected, name)

    def test_rederive_and_metadata(self):
        self.assertEqual(len(self.stored), 3)
        self.assertEqual(sum(r["bytes"] for r in self.stored), 2333)
        for old, new in zip(self.stored, self.fresh):
            for k, v in new.items():
                self.assertEqual(old[k], v, k)
            self.assertTrue(old["lsda_equal"])
            self.assertEqual(len(old["operand_pairs"]), len(set(old["operand_pairs"].values())))
            self.assertEqual(set(old["operand_pairs"]), set(old["target_destinations"]))

    def test_negative_controls(self):
        fixed_rej, reloc_drop, shifted = VERIFY.run_controls(self.fresh, self.blob, self.target)
        self.assertEqual(fixed_rej, sum(r["non_relocation_bytes"] for r in self.fresh))
        self.assertEqual(reloc_drop, 3)
        self.assertEqual(shifted, 3)
        bad = bytearray(self.blob)
        bad[0] ^= 1
        with self.assertRaises(ValueError):
            VERIFY.derive(self.functions, bytes(bad), None)

    def test_registered_shard_and_pins(self):
        bw = json.loads((ROOT / "research/byte-windows.json").read_text())
        shard_rel = "research/byte-windows/agy-runtime-batch1.json"
        self.assertIn(shard_rel, bw["shards"])
        for rel in (
            "research/work-items/RE-012-node115-agy-runtime-batch1/bodies.bin",
            "research/work-items/RE-012-node115-agy-runtime-batch1/records.json",
        ):
            self.assertEqual(bw["evidence_sha256"][rel], hashlib.sha256((ROOT / rel).read_bytes()).hexdigest())
        wins = {w["start"]: w for w in json.loads((ROOT / shard_rel).read_text())["windows"]}
        self.assertEqual(len(wins), 3)
        for r in self.stored:
            w = wins[r["start"]]
            self.assertEqual((w["end"], w["component"]), (r["end"], "node-runtime"))
            self.assertIsNone(w.get("dependency"))
            self.assertEqual((w.get("prior_candidate") or w)["source"]["body_sha256"], r["source_body_sha256"])


if __name__ == "__main__":
    unittest.main()
