"""Verify node #115 vote-map placements, decoder pairs, dispatch and unwind evidence."""
from copy import deepcopy
import json
from pathlib import Path
import runpy
import unittest

WORK = Path(__file__).resolve().parents[1]/"research/work-items"
PACKET = WORK/"RE-002-i11364-unwind-sweep-foundation-vote-maps"
PREVIOUS = WORK/"RE-001-i3906-vote-upload-placement"
vote = runpy.run_path(str(PACKET/"replay.py"))
cs = vote["cs"]
LEFT, RIGHT = 0x2D9B800, 0x3CC0BB0


class VoteMapFrames(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.image = vote["uc"].load_target()
        cls.original = json.loads((PACKET/"records.json").read_bytes())
        cls.md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
        cls.md.detail = True

    def setUp(self):
        self.doc = deepcopy(self.original)
        self.rows = {row["start"]: row for row in self.doc["rows"]}
        self.plan = vote["plan"]()

    def compare(self):
        return vote["compare"](self.doc, self.image)

    def test_full_ledger_and_prior_placements(self):
        summary, ledger = self.compare()
        self.assertEqual(ledger, (PACKET/"results.tsv").read_text())
        self.assertEqual(summary, json.loads((PACKET/"placements.json").read_bytes()))
        self.assertEqual(sum(n for n, *_ in self.plan.values()), 25147)
        self.assertEqual(sum(len(r["jump_bytes"])//8 for r in summary.values() if isinstance(r, dict)
                             and "jump_bytes" in r), 320)
        code = b"".join(self.image.body(a, 9346) for a in (LEFT, RIGHT))
        self.assertEqual(code, (PREVIOUS/"placed.bin").read_bytes()[6061:])
        tables = b"".join(bytes.fromhex(summary[hex(a)]["jump_bytes"]) for a in (LEFT, RIGHT))
        self.assertEqual(tables, (PREVIOUS/"jumps.bin").read_bytes())

    def test_constructor_exception_table_extent(self):
        previous = WORK/"RE-001-node115-vote-map-from-unique/records.json"
        for expected, model in zip((LEFT, RIGHT), json.loads(previous.read_bytes())["models"], strict=True):
            self.assertEqual(int(model["address"], 16), expected)
            blob = bytes.fromhex(model["lsda"])
            at = self.image._offset(".gcc_except_table", self.image.fdes[expected]["lsda"])
            self.assertEqual(blob, self.image.data[at:at+72])
            self.assertEqual(blob, bytes.fromhex(self.rows[expected]["frame"]["lsda"])+bytes(3))

    def test_copy_pairs(self):
        sets = vote["family"](self.rows, self.plan, self.image, self.md)
        self.assertEqual(len(sets["constructors"]["differences"]), 255)
        self.assertEqual(sets["constructors"]["destinations"]["0xf04"], ["0x2e46010", "0x3d2a730"])
        for group, stats in (("visitors", (5, 4680, 417, 59)), ("helpers", (24, 8646, 267, 35))):
            rows = sets[group]
            self.assertEqual((len(rows), sum(r["size"] for r in rows),
                              sum(len(r["differences"]) for r in rows),
                              sum(x != y for r in rows for x, y in r["destinations"].values())), stats)

    def test_constructor_call_cannot_be_redirected(self):
        i = self.rows[LEFT]["relocations"].index([0xF04, 4])
        self.plan[LEFT][3][i] = self.plan[RIGHT][3][i]
        with self.assertRaisesRegex(ValueError, "placed code"):
            vote["place"](self.rows[LEFT], self.plan[LEFT], self.image, self.md)

    def test_jump_to_another_real_block(self):
        table = self.rows[LEFT]["tables"][0]
        table[0] = next(k for k in table if k != table[0])
        with self.assertRaisesRegex(ValueError, "placed jump table"):
            vote["place"](self.rows[LEFT], self.plan[LEFT], self.image, self.md)

    def test_subtable_base(self):
        row = self.rows[RIGHT]
        row["addends"][row["relocations"].index([0x411, 2])] = -4
        with self.assertRaisesRegex(ValueError, "table addend"):
            vote["place"](row, self.plan[RIGHT], self.image, self.md)

    def test_tail_call_is_not_a_direct_call(self):
        self.plan[0x46F31B0][2][0][1] += 1
        with self.assertRaisesRegex(ValueError, "caller destination"):
            vote["callers"](self.image, self.plan, self.md)

    def test_loop_mismatch_and_retry_edges(self):
        loops = vote["paths"](self.rows, self.plan, self.image, self.md)
        for loop, miss, back in zip(loops, (0x2E464D9, 0x46F320A), (0x2E460D4, 0x46F31C0), strict=True):
            self.assertEqual([s for s in loop if s.startswith("jne ")],
                             [f"jne {miss:#x}"]*3 + [f"jne {back:#x}"])
            self.assertEqual(loop[14].split()[-1], "0xffff")
            self.assertEqual(self.image.body(miss, 2), b"\x31\xc0")

    def test_wrong_search_closure(self):
        self.rows[0x4555D80]["names"][4] = self.rows[0x3CC87B0]["symbol"]
        with self.assertRaisesRegex(ValueError, "search closure"):
            vote["paths"](self.rows, self.plan, self.image, self.md)

    def test_different_section_placements_must_agree(self):
        other, = self.doc["alternate"]
        other["tables"][0][0] += 1
        with self.assertRaisesRegex(ValueError, "second equality instance"):
            self.compare()

    def test_original_padding_is_rejected(self):
        for old in self.doc["controls"]:
            with self.subTest(a=hex(old["start"])):
                frame = vote["shared"]["decode"](old["frame"])
                self.assertEqual(vote["uc"].differences(frame, self.image.frame(old["start"])), ["cfa"])
                self.assertEqual(old["frame"]["cfa"], self.rows[old["start"]]["frame"]["cfa"]+"00000000")

    def test_changed_exception_table_with_new_digest(self):
        row = self.rows[LEFT]
        raw = bytearray.fromhex(row["frame"]["lsda"])
        raw[-1] ^= 1
        row["frame"]["lsda"] = raw.hex()
        shared = vote["shared"]
        row["record"] = shared["ledger"].frame_digest(shared["decode"](row["frame"]))
        with self.assertRaisesRegex(ValueError, "frame differs"):
            self.compare()

    def test_wrong_target(self):
        self.doc["target_sha256"] = "0"*64
        with self.assertRaisesRegex(ValueError, "target digest"):
            self.compare()


if __name__ == "__main__":
    unittest.main()
