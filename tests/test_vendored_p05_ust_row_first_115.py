import importlib.util
import json
from pathlib import Path
import unittest

PACKET = Path(__file__).resolve().parents[1] / "research/work-items/RE-002-node115-vendored-p05-ust-row-first"


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


replay = load("p05_ust_row_first", PACKET / "replay.py")


class UstRowFirstTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.proof = json.loads((PACKET / "records.json").read_bytes())

    def test_replay(self):
        self.assertEqual(replay.replay(self.proof["models"]), self.proof)
        self.assertEqual((PACKET / "bodies.bin").read_bytes(), replay.image_of(self.proof["models"]))
        self.assertEqual([(r["start"], r["end"]) for r in self.proof["records"]],
                         [(0x1dcfff0, 0x1dd041e), (0x1dd2b70, 0x1dd2f5d), (0x1e7f640, 0x1e8069c)])

    def test_mismatch_is_recorded(self):
        seed, evm, reader = self.proof["records"]
        self.assertEqual(seed["mismatch_outside"], [])
        self.assertEqual(evm["mismatch_outside"], [])
        self.assertEqual([m["offset"] for m in reader["mismatch_outside"]], replay.MISMATCH[0x1e7f640])
        self.assertEqual({(m["ours"], m["node115"]) for m in reader["mismatch_outside"]}, {(0x80, 0x88), (0x88, 0x80)})

    def test_seed_calls_reader(self):
        seed = self.proof["records"][0]
        self.assertIn(dict(role=replay.READER, target=0x1e7f640), seed["calls"])
        evm = self.proof["records"][1]
        self.assertIn(dict(role=replay.EVM_READER, target=0x1f16c30), evm["calls"])

    def test_reject_other_byte(self):
        for i in range(3):
            wrong = json.loads(json.dumps(self.proof["models"], sort_keys=True))
            body = bytearray.fromhex(wrong[i]["body"])
            body[0x10] ^= 1
            wrong[i]["body"] = body.hex()
            with self.assertRaisesRegex(ValueError, "mismatch outside relocations"):
                replay.replay(wrong)

    def test_reject_other_callee(self):
        role = replay.READER
        replay.CALLS[0x1dcfff0][role] += 16
        try:
            with self.assertRaisesRegex(ValueError, "call of"):
                replay.replay(self.proof["models"])
        finally:
            replay.CALLS[0x1dcfff0][role] -= 16

    def test_shard_label(self):
        reg = load("p05_ust_row_first_register", PACKET / "register.py")
        self.assertEqual(reg.SHARD.read_text(), json.dumps(reg.windows(), indent=1, sort_keys=True) + "\n")
        w = {x["start"]: x for x in reg.windows()["windows"]}
        self.assertNotIn(0x1e7f640, w)
        owner = json.loads((PACKET.parents[2] / "research/byte-windows/re-010-node115-user-state-json.json").read_text())
        self.assertIn(0x1e7f640, {x["start"] for x in owner["windows"]})
        self.assertNotIn("unmatched", w[0x1dcfff0]["label"])
        self.assertNotIn("unmatched", w[0x1dd2b70]["label"])


if __name__ == "__main__":
    unittest.main()
