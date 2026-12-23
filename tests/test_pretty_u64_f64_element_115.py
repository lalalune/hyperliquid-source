import importlib.util
import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-008-node115-pretty-u64-f64-element"
sys.path.insert(0, str(ROOT / "tools"))
from byte_progress import compare  # noqa: E402


def load(name):
    spec = importlib.util.spec_from_file_location("pu64f64_" + name, PACKET / (name + ".py"))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class PrettyU64F64ElementTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.doc = json.loads((PACKET / "records.json").read_text())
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
                         [(0x4714880, 0x4714ca3)])
        for r, code, target in self.cases():
            result = compare(code, target, r["relocations"])
            self.assertTrue(result["relocation_qualified"], r["id"])
            self.assertEqual(result["equal_non_relocation_bytes"], len(code) - result["relocation_bytes"])
            self.assertEqual((r["component"], r["dependency"]), ("foundation", "vendored-crates"))

    def test_shard(self):
        shard = json.loads((ROOT / self.register.SHARD).read_text())["windows"]
        self.assertEqual(shard, self.register.rows(self.doc))
        reg = json.loads((ROOT / "research/byte-windows.json").read_text())
        self.assertIn(self.register.SHARD, reg["shards"])

    def test_reject_changed_bytes(self):
        for r, code, target in self.cases():
            masked = {x["offset"] + j for x in r["relocations"] for j in range(4)}
            for at in range(0, len(code), 7):
                if at in masked:
                    continue
                bad = code[:at] + bytes([code[at] ^ 1]) + code[at + 1:]
                self.assertFalse(compare(bad, target, r["relocations"])["relocation_qualified"])

    def test_callees(self):
        rel = {x["offset"]: x for x in self.doc["records"][0]["relocations"]}
        self.assertEqual(rel[488]["target"], "0x37be790")
        self.assertIn("serialize_u64", rel[488]["symbol"])
        self.assertEqual(rel[507]["target"], "0x4714410")
        self.assertEqual(len(rel), 24)


if __name__ == "__main__":
    unittest.main()
