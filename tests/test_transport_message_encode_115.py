"""Issue #3911. Placement and corruption controls for three #115 message encoders."""
import json
from pathlib import Path
import runpy
import unittest
from unittest.mock import patch

PACKET = Path(__file__).resolve().parents[1] / "research/work-items/RE-012-node115-transport-message-encode"
r = runpy.run_path(str(PACKET / "rebuild.py"))
SIZE = r["SIZE"]


class MessageEncoders(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        saved = json.loads((PACKET / "records.json").read_text())
        cls.rows, cls.last = saved["records"], saved["outlined"]
        cls.src = bytes.fromhex((PACKET / "rebuilt.hex").read_text())
        cls.placed = bytes.fromhex((PACKET / "placed.hex").read_text())
        cls.im = r["load_shared"]().image()

    def each(self):
        for i, (_, message, start, caller) in enumerate(r["ENCODERS"]):
            with self.subTest(message):
                cut = slice(i * SIZE, (i + 1) * SIZE)
                row = self.rows[i]
                symbols = {int(k): v for k, v in row["symbols"].items()}
                yield r["bind"](start, caller), row, symbols, self.src[cut], self.placed[cut]

    def guarded(self, start, end):
        read = self.im.read

        def inner(a, n):
            self.assertTrue(a + n <= start or a >= end, hex(a))
            return read(a, n)
        return patch.object(self.im, "read", inner)

    def test_replay_without_reading_the_encoder(self):
        for shared, row, symbols, src, placed in self.each():
            with self.guarded(shared.START, shared.END):
                found, candidates = shared.predict(self.im, src, row["object"])
            self.assertEqual((found, candidates), (symbols, row["candidates"]))
            self.assertEqual(shared.place(src, row["object"]["relocations"], found), placed)
            self.assertEqual(self.im.read(shared.START, SIZE), placed)

    def test_every_operand_matters(self):
        family = r["sizing_family"](self.im, r["load_shared"]())
        self.assertEqual(len(family), 10)
        for shared, row, symbols, src, placed in self.each():
            refs = row["object"]["relocations"]
            for off in symbols:
                self.assertNotEqual(shared.place(src, refs, symbols | {off: symbols[off] + 1}), placed)
            for a in family:
                if a != symbols[177]:
                    self.assertNotEqual(shared.place(src, refs, symbols | {177: a, 601: a}), placed)
            for a in row["candidates"]["schedulers"]:
                if a != symbols[70]:
                    self.assertNotEqual(shared.place(src, refs, symbols | {70: a}), placed)

    def test_source_corruption(self):
        for shared, row, symbols, src, placed in self.each():
            refs = row["object"]["relocations"]
            for i in range(SIZE):
                changed = bytearray(src)
                changed[i] ^= 1
                try:
                    result = shared.place(changed, refs, symbols)
                except ValueError:
                    continue
                self.assertNotEqual(result, placed, hex(i))

    def test_encoders_are_not_interchangeable(self):
        bodies = [placed for *_, placed in self.each()]
        self.assertEqual(len(set(bodies)), 3)

    def test_outlined_encoder(self):
        shared = r["load_shared"]()
        start, end, _, off, _ = r["OUTLINED"]
        compare = shared.compare
        reads = []
        read = self.im.read

        def spy(a, n):
            reads.append((a, n))
            return read(a, n)
        with patch.object(self.im, "read", spy):
            placed, row = r["outlined"](shared, self.im)
        self.assertEqual((placed, row), (self.placed[3 * SIZE:], self.last))
        # The compared range is read once, after placement.
        self.assertEqual([x for x in reads if x[0] < end and sum(x) > start], [(start, end - start)])
        self.assertEqual(len(row["dispatchers"]), 10)
        for a in row["dispatchers"]:
            if a != row["callee"]:
                wrong = placed[:off] + (a - start - off - 4).to_bytes(4, "little", signed=True) + placed[off+4:]
                self.assertFalse(compare(wrong, read(start, end - start), [])["raw_equal"])


if __name__ == "__main__":
    unittest.main()
