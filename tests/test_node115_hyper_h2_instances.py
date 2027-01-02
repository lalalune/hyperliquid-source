"""RE-002-node115-hyper-h2-instances: packet verification, registration and corruption controls."""
import importlib.util
import json
import struct
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-002-node115-hyper-h2-instances"
SHARD = ROOT / "research/byte-windows/dep-hyper-h2-instances.json"


class HyperH2Instances(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        spec = importlib.util.spec_from_file_location("hyper_h2_instances", PACKET / "census.py")
        cls.m = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(cls.m)
        cls.t = cls.m.match.Target()
        cls.doc = json.loads((PACKET / "census.json").read_text(encoding='utf-8'))
        cls.bodies = (PACKET / "bodies.bin").read_bytes()

    def test_verify(self):
        doc = self.m.match.verify(PACKET, self.t)
        self.assertEqual((doc["window_count"], doc["total_bytes"]), (58, 78260))
        self.assertEqual([r["start"] for r in doc["refused"]], ["0x1708e70", "0x2b913d0"])

    def test_registered(self):
        sha = self.m.match.sha
        want = self.m.build_delta(self.doc["records"], sha(self.bodies), sha((PACKET / "census.json").read_bytes()))
        actual = json.loads(SHARD.read_text(encoding='utf-8'))["windows"]
        unwrapped = []
        for w, exp in zip(actual, want["windows"], strict=True):
            orig = w
            while isinstance(orig, dict) and orig != exp and "prior_candidate" in orig:
                orig = orig["prior_candidate"]
                self.assertEqual((orig["start"], orig["end"], orig["target_body_sha256"]),
                                 (w["start"], w["end"], w["target_body_sha256"]))
            unwrapped.append(orig)
        self.assertEqual(unwrapped, want["windows"])
        index = json.loads((ROOT / "research/byte-windows.json").read_text(encoding='utf-8'))
        self.assertIn(SHARD.relative_to(ROOT).as_posix(), index["shards"])
        for path, digest in want["evidence_sha256"].items():
            self.assertEqual(index["evidence_sha256"][path], digest)

    def test_changed_byte_is_refused(self):
        for r in self.doc["records"]:
            body = bytearray(self.bodies[r["source_offset"]:r["source_offset"] + r["bytes"]])
            target = self.t.read(r["start"], r["bytes"])
            fields = {x["offset"] + i for x in r["relocations"] for i in range(-4, 12)}
            body[next(i for i in range(len(body)) if i not in fields)] ^= 1
            self.assertFalse(self.m.match.compare(bytes(body), target, r["relocations"])["relocation_qualified"], r["id"])

    def test_jump_tables_stay_inside_the_function(self):
        seen = 0
        for r in self.doc["records"]:
            for _, dest, status in r["references"]:
                if status == "jump-table-equal":
                    first = int(dest, 16) + struct.unpack("<i", self.t.read(int(dest, 16), 4))[0]
                    self.assertTrue(r["start"] <= first < r["end"], (r["id"], dest))
                    seen += 1
        self.assertEqual(seen, 13)


if __name__ == "__main__":
    unittest.main()
