import importlib.util
import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-008-node115-abci-hardfork-tracker-pretty"
sys.path.insert(0, str(ROOT / "tools"))
from byte_progress import compare  # noqa: E402


def load(name):
    spec = importlib.util.spec_from_file_location("hf_" + name, PACKET / (name + ".py"))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class AbciHardforkTrackerPrettyTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.doc = json.loads((PACKET / "records.json").read_text(encoding='utf-8'))
        cls.body = (PACKET / "body.bin").read_bytes()
        cls.verify = load("verify")
        cls.register = load("register")
        cls.image = cls.verify.Image(cls.verify.TARGET)

    def cases(self):
        for r in self.doc["records"]:
            n = r["end"] - r["start"]
            yield r, self.body[r["source_offset"]:r["source_offset"] + n], self.image.read(r["start"], n)

    def test_windows(self):
        self.assertEqual([(r["start"], r["end"]) for r in self.doc["records"]],
                         [(0x5af9cf0, 0x5af9e01), (0x5af9e10, 0x5af9f21), (0x5af9660, 0x5af988d), (0x5af9890, 0x5af9abd)])
        for r, code, target in self.cases():
            result = compare(code, target, r["relocations"])
            self.assertTrue(result["relocation_qualified"], r["id"])
            self.assertEqual(result["equal_non_relocation_bytes"], len(code) - result["relocation_bytes"])
            self.assertEqual(r["component"], "abci")

    def test_shard(self):
        shard = json.loads((ROOT / self.register.SHARD).read_text(encoding='utf-8'))["windows"]
        expected = self.register.rows(self.doc)
        self.assertEqual(len(shard), len(expected))
        for live_w, want_w in zip(shard, expected):
            cur = live_w
            while cur != want_w and "prior_candidate" in cur:
                cur = cur["prior_candidate"]
            self.assertEqual(cur, want_w)
            self.assertEqual((live_w["start"], live_w["end"], live_w["target_body_sha256"]),
                             (want_w["start"], want_w["end"], want_w["target_body_sha256"]))
        reg = json.loads((ROOT / "research/byte-windows.json").read_text(encoding='utf-8'))
        self.assertIn(self.register.SHARD, reg["shards"])

    def test_reject_changed_bytes(self):
        for r, code, target in self.cases():
            masked = {x["offset"] + j for x in r["relocations"] for j in range(4)}
            for at in range(0, len(code), 7):
                if at in masked:
                    continue
                bad = code[:at] + bytes([code[at] ^ 1]) + code[at + 1:]
                self.assertFalse(compare(bad, target, r["relocations"])["relocation_qualified"])

    def test_field_names(self):
        self.assertEqual(self.image.read(0x93eafb, 1), b"q")
        self.assertEqual(self.image.read(0x93e6fc, 1), b"l")
        self.assertEqual(self.image.read(0x93e8f6, 34), b"trackerqrshighest_quorum_heighthtm")
        self.assertEqual(self.image.read(0x93e918, 3), b"adu")


if __name__ == "__main__":
    unittest.main()
