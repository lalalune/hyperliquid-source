"""RE-012 packet: node #115 unknown-peer count 0x4fabf60 (unmatched same-extent candidate)."""
import hashlib
import importlib.util
import json
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-012-node115-node-runtime-peer-count-wave35"
SPEC = importlib.util.spec_from_file_location("node_runtime_peer_count_wave35_compare", PACKET / "compare.py")
COMPARE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(COMPARE)


class NodeRuntimePeerCountWave35(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.models = json.loads((PACKET / "model.json").read_text())["models"]
        cls.stored = json.loads((PACKET / "result.json").read_text())["results"]
        cls.fresh = [COMPARE.compare(m, c) for m, c in zip(cls.models, COMPARE.CASES["cases"])]

    def test_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-012-node115-node-runtime-peer-count-wave35/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'bodies.bin', 'callers.py', 'cases.json', 'compare.py', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/sampler/Cargo.toml', 'harness/sampler/src/l1map.rs', 'harness/sampler/src/lib.rs', 'harness/src/main.rs', 'harness/src/peers.rs', 'model.json', 'offline.log', 'records.json', 'result.json'])
        for line in (PACKET / "MANIFEST.sha256").read_text().splitlines():
            expected, name = line.split(None, 1)
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), expected, name)

    def test_replay(self):
        self.assertEqual(self.fresh, self.stored)
        body, rec = COMPARE.records(self.models, self.fresh)
        self.assertEqual((PACKET / "bodies.bin").read_bytes(), body)
        self.assertEqual(json.loads((PACKET / "records.json").read_text()), rec)

    def test_numbers(self):
        r = self.stored[0]
        self.assertEqual((r["target_bytes"], r["model_bytes"], r["equal_insns"], r["model_insns"], r["target_insns"]), (943, 943, 237, 249, 252))
        self.assertEqual((r["relocation_fields"], r["bound_fields_agree"], r["bound_fields_disagree"]), (7, 7, []))
        self.assertTrue(r["cfi_equal"] and r["augmentation_equal"])
        self.assertFalse(r["lsda_equal"])
        self.assertEqual(r["masked_differing_bytes"], 322)

    def test_withdrawn_for_the_matched_body(self):
        shards = ROOT / "research/byte-windows"
        self.assertEqual(json.loads((shards / "node-runtime-peer-count-wave35.json").read_text())["windows"], [])
        (w,) = json.loads((shards / "fp-node-runtime-3927-dec24-wave27.json").read_text())["windows"]
        self.assertEqual((w["start"], w["end"], w["component"]), (0x4fabf60, 0x4fac30f, "node-runtime"))

    def test_changed_model_rejected(self):
        for m, c, want in zip(self.models, COMPARE.CASES["cases"], self.stored):
            bad = dict(m, body=("cc" + m["body"][2:]))
            self.assertNotEqual(COMPARE.compare(bad, c), want)


if __name__ == "__main__":
    unittest.main()
