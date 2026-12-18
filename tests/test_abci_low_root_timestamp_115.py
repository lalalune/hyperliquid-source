"""Offline timestamp root format and descriptor controls for #3923 / #11359."""
import copy
import importlib.util
import json
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-009-node115-abci-low-root-timestamp"
spec = importlib.util.spec_from_file_location("timestamp", PACKET / "verify.py")
v = importlib.util.module_from_spec(spec)
spec.loader.exec_module(v)


class Timestamp(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.node = v.leaf.Image(v.leaf.TARGET.read_bytes(), target=True)
        cls.result = json.loads((PACKET / "records.json").read_bytes())
        cls.body = (PACKET / "bodies.bin").read_bytes()

    def test_target_identity_extent_and_fields(self):
        self.assertEqual(v.leaf.sha(self.node.data), v.leaf.SHA)
        row, = self.result["records"]
        self.assertEqual((row["start"], row["end"]), (v.START + v.TARGET_SKIP, v.START + v.SIZE))
        self.assertLess(v.START, 0x3d6b420)
        self.assertIn((v.START, v.START + v.SIZE), self.node.fdes)
        self.assertEqual(row["unmasked"], 360)
        self.assertEqual(row["controls_rejected"], 33)
        self.assertEqual(len(row["relocations"]), 15)
        self.assertEqual(v.leaf.fields(v.START + v.TARGET_SKIP, self.node.read(v.START + v.TARGET_SKIP, v.SIZE - v.TARGET_SKIP)),
                         {r["offset"]: (r["kind"], r["target"]) for r in row["relocations"]})

    def test_descriptor_path_and_reject_wrong_slot_or_layout(self):
        self.assertEqual(v.path(self.node), self.result["records"][0]["path"])
        addr = v.DESCRIPTORS[0] + 24
        original = self.node.dynamic[addr]
        try:
            self.node.dynamic[addr] = (8, original[1] + 1)
            with self.assertRaisesRegex(ValueError, "visit slot"):
                v.path(self.node)
        finally:
            self.node.dynamic[addr] = original
        read = self.node.read
        try:
            self.node.read = lambda a, n: bytes(n) if a == v.DESCRIPTORS[0]+8 else read(a, n)
            with self.assertRaisesRegex(ValueError, "timestamp layout"):
                v.path(self.node)
        finally:
            self.node.read = read

    def test_replay_rejects_rebinding_and_opcode(self):
        v.leaf.replay(PACKET, self.result, self.body, self.node, False)
        bad = copy.deepcopy(self.result)
        bad["records"][0]["relocations"][0]["target_destination"] += 1
        with self.assertRaisesRegex(ValueError, "changed edge"):
            v.leaf.replay(PACKET, bad, self.body, self.node, False)
        with self.assertRaisesRegex(ValueError, "non-relocation"):
            v.leaf.replay(PACKET, self.result, bytes([self.body[0]^1])+self.body[1:], self.node, False)

    def test_registration(self):
        shard = json.loads((ROOT / "research/byte-windows/fp-abci.json").read_bytes())
        window, = [w for w in shard["windows"] if w["start"] == v.START + v.TARGET_SKIP]
        self.assertEqual(window["end"], v.START + v.SIZE)
        self.assertEqual(window["evidence"], str((PACKET / "records.json").relative_to(ROOT)))
        pins = json.loads((ROOT / "research/byte-windows.json").read_bytes())["evidence_sha256"]
        for name in ("records.json", "bodies.bin"):
            path = PACKET / name
            self.assertEqual(pins[str(path.relative_to(ROOT))], v.leaf.sha(path.read_bytes()))


if __name__ == "__main__":
    unittest.main()
