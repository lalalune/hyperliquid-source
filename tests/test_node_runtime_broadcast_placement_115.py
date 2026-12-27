"""Node #115 broadcast constructor. Check the assignment and its retained baseline."""
import copy
import importlib.util
import json
from pathlib import Path
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-012-i3927-broadcast-placement"
SHARD = ROOT / "research/byte-windows/re-002-node115-broadcast-channel-new.json"
spec = importlib.util.spec_from_file_location("channel_placement", PACKET / "place.py")
p = importlib.util.module_from_spec(spec)
spec.loader.exec_module(p)


@unittest.skipUnless(p.original.ELF.is_file(), "requires node #115")
class BroadcastPlacement(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.node = p.original.Node()
        cls.raw = (p.SOURCE / "bodies.bin").read_bytes()
        cls.placed, cls.result = p.measure(cls.node)

    def test_unmasked_fde_and_callees(self):
        self.assertEqual(self.result, json.loads((PACKET / "comparison.json").read_bytes()))
        self.assertEqual(self.placed, (PACKET / "placed.bin").read_bytes())
        self.assertEqual(self.placed, self.node.read(p.START, self.node.extent(p.START)))
        self.assertEqual((self.result["raw_before"], self.result["raw_after"]), (333, 377))
        self.assertEqual([h["size"] for h in self.result["helpers"]], [438, 225])

    def test_all_fields_and_zero_preconditions(self):
        fields = self.result["fields"]
        self.assertEqual(len(fields), 13)
        for i, field in enumerate(fields):
            with self.subTest(offset=field["offset"]):
                wrong = copy.deepcopy(fields)
                wrong[i]["address"] = hex(int(field["address"], 16) + 1)
                self.assertNotEqual(p.place(self.raw, wrong), self.placed)
                corrupt = bytearray(self.raw)
                corrupt[field["offset"]] = 1
                with self.assertRaisesRegex(ValueError, "disjoint zero"):
                    p.place(corrupt, fields)
        with self.assertRaisesRegex(ValueError, "disjoint zero"):
            p.place(self.raw, [fields[0], fields[0]])

    def test_reject_redirected_got_and_plt(self):
        fields = p.original.load()[1][0]["rel"]
        got = next(f for f in fields if f["kind"] == 9)
        plt = next(f for f in fields if f["symbol"] == "_Unwind_Resume")
        slot, _ = p.resolve(self.node, got)
        unwind, = [k for k, v in self.node.rel.items() if v == "_Unwind_Resume"]
        with patch.dict(self.node.rel, {slot: 0}):
            with self.assertRaises(ValueError):
                p.resolve(self.node, got)
        with patch.dict(self.node.rel, {unwind: "memcpy"}):
            with self.assertRaisesRegex(ValueError, "PLT import"):
                p.resolve(self.node, plt)

    def test_registry_preserves_compiler_object(self):
        row, = json.loads(SHARD.read_bytes())["windows"]
        self.assertEqual((row["component"], row["dependency"]), ("foundation", "vendored-crates"))
        self.assertEqual((row["start"], row["end"]), (p.START, p.START + 377))
        self.assertIsNone(row.get("relocations"))
        self.assertEqual(row["source"]["body_sha256"], p.original.sha(self.placed))
        self.assertEqual(ROOT / row["source"]["path"], PACKET / "placed.bin")
        old = row["prior_candidate"]
        self.assertEqual(old["id"], row["id"])
        self.assertEqual(old["source"]["body_sha256"], p.original.sha(self.raw))
        self.assertEqual(old["relocations"]["pointer"], ["models", 0, "fields"])


if __name__ == "__main__":
    unittest.main()
