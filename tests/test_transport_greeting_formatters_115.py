"""Static #115 TcpGreeting vtable, literal selection and corruption controls."""
from pathlib import Path
import runpy
import unittest

PACKET = Path(__file__).resolve().parents[1] / "research/work-items/RE-012-node115-transport-greeting-formatters"
probe = runpy.run_path(str(PACKET / "rebuild.py"))


class GreetingFields(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.result = probe["replay"]()

    def test_vtable_fan_in(self):
        rows = self.result["records"]
        self.assertEqual([(r["start"], r["end"]-r["start"], len(r["callers"])) for r in rows], [
            (0x2C7BC50, 25, 3), (0x2CD48D0, 51, 2), (0x57D1010, 25, 2),
            (0x581EA50, 51, 1), (0x5AA92E0, 51, 1)])
        self.assertEqual(sum(r["before"]["raw_equal_bytes"] for r in rows), 171)
        self.assertEqual([r["bindings"][0]["destination"] for r in rows],
                         [0x45A154, 0x60F5BF, 0x45A154, 0x93654F, 0x93C17E])

    def test_reject_ties_and_missing_pairs(self):
        for pairs in [[10, 20, 40, 50], [10, 20, 40]]:
            with self.assertRaisesRegex(ValueError, "ambiguity"):
                probe["pair"](15, pairs)

    def test_all_bytes_and_competing_literals(self):
        linked = bytes.fromhex((PACKET / "placed.hex").read_text())
        self.assertEqual(len(linked), 203)
        for row in self.result["records"]:
            src = bytes.fromhex(self.result["functions"][row["key"]]["body"])
            expected = linked[row["offset"]:row["offset"]+len(src)]
            refs = row["bindings"]
            for i, ref in enumerate(refs):
                self.assertEqual(len(ref["rejected"]), 1 if row["key"] == "TcpId" else 3)
                for other in ref["rejected"]:
                    wrong = refs.copy()
                    wrong[i] = dict(ref, destination=other)
                    self.assertNotEqual(probe["place"](src, row["start"], wrong), expected)
            for i in range(len(src)):
                corrupt = bytearray(src)
                corrupt[i] ^= 1
                if any(r["offset"] <= i < r["offset"]+4 for r in refs):
                    with self.assertRaisesRegex(ValueError, "invalid relocation"):
                        probe["place"](corrupt, row["start"], refs)
                else:
                    self.assertNotEqual(probe["place"](corrupt, row["start"], refs), expected)
