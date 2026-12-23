"""RE-012 packet: node #115 profiled RwLock writer with call counter 0x4fcac10 (partial, unmatched candidate)."""
import hashlib
import importlib.util
import json
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-012-node115-node-runtime-profiled-locks-wave34"
SPEC = importlib.util.spec_from_file_location("node_runtime_profiled_locks_wave34_compare", PACKET / "compare.py")
COMPARE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(COMPARE)


class NodeRuntimeProfiledLocksWave34(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.model = json.loads((PACKET / "model.json").read_text())
        cls.stored = json.loads((PACKET / "result.json").read_text())
        cls.fresh = COMPARE.compare(cls.model)

    def test_manifest(self):
        for line in (PACKET / "MANIFEST.sha256").read_text().splitlines():
            expected, name = line.split(None, 1)
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), expected, name)

    def test_replay(self):
        self.assertEqual(self.fresh, self.stored)
        body, rec = COMPARE.records(self.model, self.fresh)
        self.assertEqual((PACKET / "bodies.bin").read_bytes(), body)
        self.assertEqual(json.loads((PACKET / "records.json").read_text()), rec)

    def test_numbers(self):
        r = self.stored
        self.assertEqual((r["target_bytes"], r["model_bytes"], r["target_insns"], r["equal_insns"]), (1283, 1283, 269, 268))
        self.assertEqual((r["relocation_fields"], r["bound_fields_agree"], r["bound_fields_disagree"]), (36, 36, []))
        self.assertTrue(r["cfi_equal"])
        self.assertFalse(r["lsda_equal"])
        self.assertEqual(r["masked_differing_bytes"], 60)
        self.assertEqual([b[0] for b in r["insn_blocks"]], ["delete", "insert"])

    def test_changed_model_rejected(self):
        bad = dict(self.model, body=("cc" + self.model["body"][2:]))
        self.assertNotEqual(COMPARE.compare(bad), self.stored)

    def test_registered_as_candidate(self):
        shard = json.loads((ROOT / "research/byte-windows/node-runtime-profiled-locks-wave34.json").read_text())
        (w,) = shard["windows"]
        self.assertIn("unmatched same-extent candidate", w["label"])
        self.assertEqual((w["start"], w["end"]), (0x4fcac10, 0x4fcb113))


if __name__ == "__main__":
    unittest.main()
