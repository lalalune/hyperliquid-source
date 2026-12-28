"""RE-012 #3927. Boxed gossip listener code, unwind and vtable bindings."""
import copy
import json
from pathlib import Path
import runpy
import unittest

P = Path(__file__).resolve().parents[1] / "research/work-items/RE-012-i3927-connection-polls"
V = runpy.run_path(str(P / "verify.py"))


class ConnectionPolls(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.image = V["V"]["load_target"]()
        cls.polls = V["inputs"](cls.image)
        cls.extern = V["V"]["imports"](cls.image)
        cls.items = json.loads((P / "compiler.json").read_bytes())

    def compare(self, key, item, poll=None):
        return V["compare"](self.image, key, item, poll or self.polls[key], self.extern)

    def test_two_specializations(self):
        code = (P / "placed.bin").read_bytes()
        records = json.loads((P / "records.json").read_bytes())
        self.assertEqual(records["target_sha256"], V["V"]["SHA256"])
        self.assertEqual(len(code), 6076)
        for i, key in enumerate(("5", "6")):
            body, row = self.compare(key, self.items[key])
            self.assertEqual(records["records"][i], dict(row, code_offset=3038*i))
            self.assertEqual(code[3038*i:3038*(i+1)], body)
            self.assertEqual(row["table"], 0x64478d8 - 32*i)
            self.assertEqual(row["start"], (0x2ad5980, 0x2ad6560)[i])
            self.assertEqual((row["raw_equal"], row["fixed_equal"]), (2738-2*i, 2731))
            self.assertEqual(body[0x83b:0x83d], bytes((i, 0)))
            self.assertEqual(row["fields"][54]["address"], 0x64df4c0)
            self.assertEqual(row["fields"][54]["resolved"], "0x1680cab")
            self.assertEqual(row["landing_pads"]["0xa83"], "0xa8b")
            self.assertEqual(row["landing_pads"]["0xa99"], "0xbd8")

    def test_crossed_methods(self):
        for other in ("body", "unwind", "fields", "name"):
            with self.subTest(other=other), self.assertRaises(ValueError):
                self.compare("5", dict(self.items["5"], **{other: self.items["6"][other]}))

    def test_fixed_code_and_tls(self):
        for key, item in self.items.items():
            for at in (0, 0xc6, 0x83b, 0x83e, 0x83f, 0x840, 0xa40, 0xa8b, 3037):
                body = bytearray.fromhex(item["body"])
                body[at] ^= 1
                with self.subTest(key=key, at=at), self.assertRaises(ValueError):
                    self.compare(key, dict(item, body=body.hex()))

    def test_shift_and_substitute(self):
        for change in ({"offset": 0xa8e}, {"kind": 4}, {"addend": -5}, {"symbol": "close"}):
            item = copy.deepcopy(self.items["5"])
            item["fields"][54].update(change)
            with self.subTest(change=change), self.assertRaises(ValueError):
                self.compare("5", item)
        poll = copy.deepcopy(self.polls["6"])
        poll["paired_operands"][0]["destination"] += 8
        with self.assertRaisesRegex(ValueError, "placed poll"):
            self.compare("6", self.items["6"], poll)

    def test_tls_and_lsda(self):
        item = self.items["5"]
        with self.assertRaisesRegex(ValueError, "TLS"):
            self.compare("5", item, dict(self.polls["5"], tls_value=-0x1128))
        with self.assertRaisesRegex(ValueError, "unwind"):
            self.compare("5", dict(item, unwind=dict(item["unwind"], lsda=None)))

    def test_channel_rotation(self):
        src = "".join(f"  %{i} = phi {ty} [ %{val}, %147 ], [ undef, %93 ]\n"
                      for i, (ty, val) in enumerate(
                          (("i64", 149), ("ptr", 142), ("ptr", 135), ("i64", 132)), 153))
        src += "  store i64 %153, ptr %154\n  store i64 %156, ptr %155\n"
        out = V["C"]["rotate"](src)
        self.assertTrue(out.endswith("  store i64 %156, ptr %153\n  store i64 %155, ptr %154\n"))
        with self.assertRaisesRegex(ValueError, "channel PHI"):
            V["C"]["rotate"](src.replace("%93", "%94", 1))
