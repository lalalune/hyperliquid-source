"""RE-012 #3927. Check reply ownership and exceptional unlocks on node #115."""
import copy
import json
from pathlib import Path
import runpy
import unittest

HERE = Path(__file__).resolve().parents[1] / "research/work-items/RE-012-i3927-freeze-writer-unwind"
V = runpy.run_path(str(HERE / "verify.py"))


class FreezeWriterUnwind(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.writer = json.loads((HERE / "writer.json").read_bytes())
        cls.target = V["uc"].load_target()
        cls.image = V["x"].load_image()

    def test_first_and_second_failures(self):
        actual = V["measure"](self.writer)
        self.assertEqual(actual, [json.loads(row) for row in (HERE / "cases.jsonl").read_bytes().splitlines()])
        self.assertEqual(len(actual), 60)
        self.assertEqual(sum(len(row[-1]) for row in actual), 188)
        self.assertEqual(sum(row[-2] != row[-3] for row in actual), 36)
        self.assertIn(["act", 4, 1, True,
                       ["apply", "act0", "reply0", "act1", "reply1", "item2", "item3", "free",
                        "history", "saved", "replies", "unlock", "slow", "resume"],
                       ["apply", "act0", "reply0", "act1", "reply1", "item2", "item3", "free",
                        "history", "saved", "unlock", "slow", "resume"],
                       ["reply1", "item2", "item3", "history", "saved", "replies", "slow"]], actual)

    def test_wrong_cleanup_edges(self):
        for offset, before, after, reason in (
            (0x885, 9, 19, "Rust cleanup"),       # skip the moved vector, as in the prior build
            (0x893, 32, 16, "reply ownership"),   # use the old slot
            (0x82e, 0x68, 0x60, "item address"),  # wrong tail stride
            (0x836, 0x14, 0x33, "Rust cleanup"),  # bypass release of the allocation
            (0x89c, 8, 9, "unlock"),               # another lock state
            (0x8a5, 0xf0, 0x90, "atomic prefix"),
            (0x8aa, 0x75, 0x74, "Rust cleanup"),
        ):
            with self.subTest(offset=hex(offset)):
                body = bytearray.fromhex(self.writer["body"])
                self.assertEqual(body[offset], before)
                body[offset] = after
                changed = dict(self.writer, body=body.hex())
                _, rust, _ = V["programs"](self.target, changed)
                machine = V["Replay"](self.image, *rust)
                args = ("act", 4, 1, True)
                with self.assertRaisesRegex(ValueError, reason):
                    V["require"](machine.run_case(*args) == V["expected"](*args), "Rust cleanup")

    def test_wrong_symbol_or_exception_table(self):
        changed = copy.deepcopy(self.writer)
        next(f for f in changed["fields"] if f["offset"] == 0x895)["symbol"] = "_Unwind_Resume"
        with self.assertRaisesRegex(ValueError, "changed binding"):
            list(V["programs"](self.target, changed))
        changed = copy.deepcopy(self.writer)
        u = changed["unwind"]
        self.assertEqual(u["lsda"].count("d9040b911000"), 1)
        # A failure in Act::drop enters the pad for the following reply instead.
        u["lsda"] = u["lsda"].replace("d9040b911000", "d9040ba81000")
        with self.assertRaisesRegex(ValueError, "Rust cleanup"):
            V["measure"](changed)
        u["lsda"] = u["lsda"].replace("d9040ba81000", "d9040ba81001")
        with self.assertRaisesRegex(ValueError, "call protection"):
            list(V["programs"](self.target, changed))
