"""RE-001 #3914. L1 reader edges, failed comparisons and independent callee evidence."""
from collections import Counter
import contextlib
import csv
import copy
import io
import json
from pathlib import Path
import runpy
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-001-i3914-reader-operands-115"
sys.path[:0] = [str(ROOT / "tools"), str(ROOT / "tests")]
import byte_progress
from replaced_rows import ReplacedRows

c = runpy.run_path(str(PACKET / "calls.py"))


class Edges(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.doc = json.loads((PACKET / "helpers.json").read_bytes())
        cls.funcs = json.loads(c["READERS"].read_bytes())["functions"]
        cls.target = c["uc"].load_target()
        cls.image = c["V"]["R"]["E"].Image()
        cls.edges = list(csv.DictReader((PACKET / "calls.tsv").read_text().splitlines(), delimiter="\t"))

    def test_replay(self):
        with contextlib.redirect_stdout(io.StringIO()) as out:
            rows = c["replay"](self.doc, self.funcs, self.target, self.image)
        self.assertEqual(rows, (PACKET / "calls.tsv").read_text())
        self.assertEqual(out.getvalue(), (PACKET / "calls.log").read_text())
        self.assertEqual(Counter(r["result"] for r in self.edges),
                         dict(match=2259, extent=192, body=39, allocator=425, **{"import": 120}))

    def test_separate_witnesses_for_mismatches(self):
        targets = {int(r["destination"], 16) for r in self.edges if r["result"] in ("extent", "body")}
        self.assertEqual(len(targets), 60)
        reg = byte_progress.load_registry(ROOT)
        chain = ReplacedRows(ROOT, reg)
        for w in reg["windows"]:
            a = w["start"]
            if a in targets and w["target"] == "node115":
                self.assertEqual(w["end"], self.target.fdes[a]["end"])
                self.assertTrue(chain.compare(w)["relocation_qualified"])
                targets.remove(a)
        self.assertFalse(targets)

    def test_both_io_conventions(self):
        io_drop = runpy.run_path(str(PACKET / "io_drop.py"))
        saved = json.loads((PACKET / "io.json").read_bytes())
        with contextlib.redirect_stdout(io.StringIO()) as out:
            io_drop["replay"](saved, self.target, self.image)
        self.assertEqual(out.getvalue(), (PACKET / "io.log").read_text())
        for form in ("206", "209"):
            for reason in ("dispatch cells", "success destination", "callee frame", "cleanup code"):
                with self.subTest(form=form, reason=reason):
                    doc = copy.deepcopy(saved)
                    chain = doc[form]["chain"]
                    if reason == "dispatch cells":
                        chain["68"]["table"][6] += 1
                    elif reason == "success destination":
                        for calls in doc[form]["success"].values():
                            calls[0] += 1
                    elif reason == "callee frame":
                        chain["io"]["unwind"]["sites"].pop()
                    else:
                        chain["56"]["body"]["code"] = "00" + chain["56"]["body"]["code"][2:]
                    with self.assertRaisesRegex(ValueError, reason + "|opposite ABI"):
                        with contextlib.redirect_stdout(io.StringIO()):
                            io_drop["replay"](doc, self.target, self.image)

    def test_destination_and_helper_controls(self):
        row = c["V"]["source"]()[0]
        key = row["compiled_body_sha256"]
        op, field = next((op, field) for op, field in zip(row["placed"], self.funcs[key]["fields"])
                         if field[1] == 9 and field[3][0] == "call" and op["destination"] > 0x64e0000)
        a = row["start"]
        with self.assertRaisesRegex(ValueError, "reader destination"):
            c["destination"](self.target, self.image, a, dict(op, destination=op["destination"]+8), field)
        _, dest = c["destination"](self.target, self.image, a, op, field)
        digest = next(d for off, _, d in self.doc["copies"][key][0] if off == field[0])
        h = self.doc["helpers"][digest]
        check = lambda obj: c["compare"](self.target, dest, obj)
        self.assertEqual(check(h), ("match", []))
        raw = bytearray.fromhex(h["code"])
        raw[0] ^= 1
        self.assertEqual(check(dict(h, code=raw.hex())), ("body", [0]))
        self.assertEqual(check(dict(h, code=h["code"]+"00")), ("extent", []))
        with self.assertRaisesRegex(ValueError, "callee frame"):
            check(dict(h, unwind=dict(h["unwind"], cfa="")))
        with self.assertRaisesRegex(ValueError, "callee relocation"):
            check(dict(h, fields=h["fields"] + [h["fields"][-1]]))


if __name__ == "__main__":
    unittest.main()
