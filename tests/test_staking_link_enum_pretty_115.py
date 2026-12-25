import importlib.util
import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-008-node115-staking-link-enum-pretty"
sys.path.insert(0, str(ROOT / "tools"))
sys.path.insert(0, str(ROOT / "tests"))
from byte_progress import compare  # noqa: E402
from replaced_rows import ReplacedRows  # noqa: E402


def load(name):
    spec = importlib.util.spec_from_file_location("sl_" + name, PACKET / (name + ".py"))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class StakingLinkEnumPrettyTests(unittest.TestCase):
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
                         [(0x5363ff0, 0x5364338)])
        for r, code, target in self.cases():
            result = compare(code, target, r["relocations"])
            self.assertTrue(result["relocation_qualified"], r["id"])
            self.assertEqual(result["equal_non_relocation_bytes"], len(code) - result["relocation_bytes"])
            self.assertEqual(r["component"], "staking")

    def test_shard(self):
        shard = json.loads((ROOT / self.register.SHARD).read_text())["windows"]
        reg = json.loads((ROOT / "research/byte-windows.json").read_text())
        chains, rows = ReplacedRows(ROOT, reg), self.register.rows(self.doc)
        self.assertEqual(len(shard), len(rows))
        for active, row in zip(shard, rows):
            chains.pinned(active, lambda r: r == row)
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
        self.assertEqual(self.image.read(0x92486a, 20), b"RequestedTradingUser")
        self.assertEqual(self.image.read(0x92487e, 11), b"StakingUser")
        self.assertEqual(self.image.read(0x9246d4, 24), b"staking_usertrading_user")


if __name__ == "__main__":
    unittest.main()
