"""Issue #3911. Placement and corruption controls for the #115 EVM page decode."""
import json
from pathlib import Path
import runpy
import unittest
from unittest.mock import patch

PACKET = Path(__file__).resolve().parents[1] / "research/work-items/RE-012-node115-transport-evm-decode"
r = runpy.run_path(str(PACKET / "rebuild.py"))
START, END = r["START"], r["END"]
# Candidate list, operand offsets and expected count.
SEARCHES = (
    ("schedulers", (r["SCHEDULER"],), 14), ("names", r["NAME"], 5), ("vectors", r["ROWS"], 6),
    ("rows", r["ROW"], 2), ("drops", r["PAGE_DROP"], 5), ("results", (r["RESULT_DROP"],), 2),
)


class EvmDecode(unittest.TestCase):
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

    def test_page_destructor_corruption(self):
        body, meta = self.objects[1]
        fields = {x["offset"] + i for x in meta["relocations"] for i in range(4)}
        code = self.im.read(self.saved["page_drop"]["start"], len(body))
        for i in range(len(body)):
            changed = bytearray(body)
            changed[i] ^= 1
            row = self.base.compare(bytes(changed), code, meta["relocations"])
            self.assertEqual(row["relocation_qualified"], i in fields, hex(i))


if __name__ == "__main__":
    unittest.main()
