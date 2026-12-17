"""Issue #3911. Placement and corruption controls for the #115 ABCI greeting decode."""
import json
from pathlib import Path
import runpy
import unittest
from unittest.mock import patch

PACKET = Path(__file__).resolve().parents[1] / "research/work-items/RE-012-node115-transport-abci-decode"
r = runpy.run_path(str(PACKET / "rebuild.py"))
START, END = r["START"], r["END"]
# Candidate list, operand offsets and expected count.
SEARCHES = (
    ("schedulers", (r["SCHEDULER"],), 14), ("decoders", r["DECODE"], 2),
    ("drops", r["VALUE_DROP"], 16), ("drops", (r["RESULT_DROP"],), 16),
)


class AbciDecode(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.saved = json.loads((PACKET / "records.json").read_text())
        cls.row = cls.saved["wrapper"]
        cls.base = r["load_limited"]()
        cls.im = cls.base.image()
        cls.objects = r["split"](bytes.fromhex((PACKET / "rebuilt.hex").read_text()), cls.saved)
        cls.src, meta = cls.objects[0]
        cls.refs = meta["relocations"]
        cls.placed = bytes.fromhex((PACKET / "placed.hex").read_text())
        cls.symbols = {int(k): v for k, v in cls.row["symbols"].items()}

    def test_replay_without_reading_the_wrapper(self):
        read = self.im.read

        def guarded(a, n):
            self.assertTrue(a + n <= START or a >= END, hex(a))
            return read(a, n)

        # Searches look at every FDE, so keep this one out of reach.
        ends = {a: e for a, e in self.im.fde_ends.items() if a != START}
        with patch.object(self.im, "read", guarded), patch.object(self.im, "fde_ends", ends):
            symbols, candidates = r["predict"](self.im, self.base, self.objects)
        self.assertEqual((symbols, candidates), (self.symbols, self.row["candidates"]))
        self.assertEqual(self.base.place(self.src, self.refs, symbols), self.placed)
        self.assertEqual(self.im.read(START, END - START), self.placed)

    def test_every_operand_matters(self):
        place = self.base.place
        for off in self.symbols:
            wrong = self.symbols | {off: self.symbols[off] + 1}
            self.assertNotEqual(place(self.src, self.refs, wrong), self.placed)
        for key, offs, count in SEARCHES:
            found = self.row["candidates"][key]
            self.assertEqual(len(found), count)
            for a in found:
                wrong = self.symbols | dict.fromkeys(offs, a)
                self.assertEqual(place(self.src, self.refs, wrong) == self.placed,
                                 a == self.symbols[offs[0]], (key, hex(a)))

    def test_wrapper_corruption(self):
        for i in range(len(self.src)):
            changed = bytearray(self.src)
            changed[i] ^= 1
            try:
                result = self.base.place(changed, self.refs, self.symbols)
            except ValueError:
                continue
            self.assertNotEqual(result, self.placed, hex(i))

    def test_destructor_corruption(self):
        bodies = {len(body): body for body, _ in self.objects[1:]}
        self.assertEqual([c["start"] for c in self.saved["callees"]], [0x4F33BB0, 0x4F2D8C0, 0x4F34450])
        for row in self.saved["callees"]:
            body = bodies[row["end"] - row["start"]]
            fields = {x["offset"] + i for x in row["relocations"] for i in range(4)}
            code = self.im.read(row["start"], len(body))
            for i in range(len(body)):
                changed = bytearray(body)
                changed[i] ^= 1
                result = self.base.compare(bytes(changed), code, row["relocations"])
                self.assertEqual(result["relocation_qualified"], i in fields, hex(i))


if __name__ == "__main__":
    unittest.main()
