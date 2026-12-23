"""RE-001 #3906. Validate the two tuple cleanup destinations, including a partial prefix."""
import copy
import hashlib
import json
from pathlib import Path
import runpy
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-001-node115-foundation-paramtype-tuple"
api = runpy.run_path(str(PACKET / "verify.py"))


class TupleCleanupTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.proof, cls.writer, cls.image = api["inputs"]()
        cls.facts = json.loads((PACKET / "tuple.json").read_bytes())

    def test_cleanup_cases(self):
        result = api["verify"](self.facts, self.proof, self.writer, self.image)
        self.assertEqual(result, dict(cases=25, steps=3401, instructions=268))

    def test_linked_stand_ins(self):
        # Caller-specific type evidence must identify both existing linked images.
        shard = ROOT / "research/byte-windows/dep-rust-core-02.json"
        starts = {api["PARTIAL"], api["COMPLETE"]}
        windows = [w for w in json.loads(shard.read_bytes())["windows"]
                   if w["target"] == "node115" and w["start"] in starts]
        self.assertEqual({w["start"] for w in windows}, starts)
        self.assertEqual(len(windows), 2)
        body = bytes.fromhex(self.facts["drop"]["body"])
        self.assertEqual(len(body), 124)
        for w in windows:
            with self.subTest(start=hex(w["start"])):
                code = self.image.read(w["start"], 124, ".text")
                self.assertEqual(hashlib.sha256(code).hexdigest(), w["target_body_sha256"])
                self.assertEqual(api["parent"]["match"](self.facts["drop"], code, w["start"], self.image),
                                 [("_rjem_sdallocx", 0x635de30)]*2)
                fields = {i for off in (32, 110) for i in range(off, off+4)}
                for i in range(124):
                    if i not in fields:
                        bad = code[:i] + bytes([code[i] ^ 1]) + code[i+1:]
                        self.assertIsNone(api["parent"]["match"](self.facts["drop"], bad,
                                                                 w["start"], self.image))

    def test_reject_wrong_callee_and_lsda(self):
        for kind in ("edge", "table", "type", "slot"):
            changed = copy.deepcopy(self.facts)
            if kind == "edge":
                edge, = [b for b in changed["bindings"]["writer"] if b[0] == 1049]
                edge[1] = api["PARTIAL"]
            elif kind == "table":
                changed["collect_lsda"] = "00" + changed["collect_lsda"][2:]
            elif kind == "type":
                changed["drop"]["role"] = "drop_in_place::<Vec<Vec<u8>>>"
            else:
                changed["bindings"]["collect"][3][2] += 1
            with self.subTest(kind=kind), self.assertRaises(ValueError):
                api["verify"](changed, self.proof, self.writer, self.image)

    def test_single_unit_writer_rejected(self):
        other = json.loads((api["DISPLAY_PACKET"] / "writer-models.json").read_bytes())["1"]
        with self.assertRaisesRegex(ValueError, "wrong FDE"):
            api["verify"](self.facts, self.proof, other, self.image)


if __name__ == "__main__":
    unittest.main()
