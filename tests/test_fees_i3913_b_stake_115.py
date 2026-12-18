"""Static controls for the two upper #115 fee selectors and their drivers."""
import copy
import json
from pathlib import Path
import runpy
import unittest

ROOT = Path(__file__).resolve().parents[1]
HERE = ROOT / "research/work-items/RE-004-i3913-b-stake"
V = runpy.run_path(str(HERE / "verify.py"))


class StakeEvidence(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.image = (ROOT / "artifacts/node/115/hl-node").read_bytes()
        cls.records = json.loads((HERE / "records.json").read_text())
        cls.read = staticmethod(V["image_tools"](cls.image)[0])

    def test_full_static_replay(self):
        expected = self.records.copy()
        V["check_probe"](expected.pop("probe"))
        self.assertEqual(V["audit"](self.image), expected)

    def test_wrong_digest(self):
        with self.assertRaisesRegex(ValueError, "wrong #115"):
            V["audit"](self.image[:1024])

    def test_no_swapped_jump_tables(self):
        a, b = V["SELECTORS"]
        table_a, table_b = [v[0] for v in V["SELECTORS"].values()]
        for start, table, other in [(a, table_a, table_b), (b, table_b, table_a)]:
            with self.assertRaisesRegex(ValueError, "VIP"):
                V["table_targets"](start, table, self.read(other, 20))

    def test_borrow_carry_status_and_collector_destination(self):
        for start in V["SELECTORS"]:
            body = self.read(start, 6680)
            for addr in (0x54C35CB, 0x54C378F, 0x54C39D0, 0x54C39DE, 0x54C3A3A, 0x54C3AA1):
                with self.subTest(start=hex(start), site=hex(addr)):
                    changed = bytearray(body)
                    changed[addr - 0x54C2AF0] ^= 1
                    ins = V["decode"](bytes(changed), start)
                    with self.assertRaisesRegex(ValueError, "stake at"):
                        V["stake_checks"](start, ins)

    def test_no_substituted_literals_or_placed_source_fields(self):
        original = self.records["probe"]
        for idx in (1, 2, 3):
            changed = copy.deepcopy(original)
            changed["fields"][idx]["literal"] = "00"
            with self.assertRaisesRegex(ValueError, "probe literal"):
                V["check_probe"](changed)
        for field in original["fields"]:
            body = bytearray.fromhex(original["raw"])
            body[field["offset"]] ^= 1
            with self.assertRaisesRegex(ValueError, "source field"):
                V["check_probe"](dict(original, raw=body.hex(), sha256=V["sha"](body)))
