"""RE-001 #3914. Recompute the L1 reader comparisons and challenge the new inputs."""
from collections import Counter
import contextlib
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

v = runpy.run_path(str(PACKET / "verify.py"))


class Readers(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.doc = json.loads((PACKET / "comparison.json").read_bytes())
        cls.rows = v["source"]()

    def test_replay(self):
        with contextlib.redirect_stdout(io.StringIO()) as out:
            total = v["check"](self.doc)
        self.assertEqual(out.getvalue(), (PACKET / "replay.log").read_text())
        self.assertEqual((total["fixed"], total["sites"]), (246928, 1674))
        self.assertEqual((total["bytes"], total["obj"], total["table"]), (468, 1098, 117))

    def test_registered_range_and_history(self):
        reg = byte_progress.load_registry(ROOT)
        chain = ReplacedRows(ROOT, reg)
        evidence = (PACKET / "comparison.json").relative_to(ROOT).as_posix()
        self.assertEqual(json.loads(chain.evidence(evidence)), self.doc)
        rows = {w["id"]: w for w in reg["windows"]}
        old = Counter()
        for rec in self.rows:
            row = chain.pinned(rows[rec["id"]], lambda r: r["evidence"] == evidence)
            self.assertEqual((row["component"], row.get("dependency")), ("l1-shared", None))
            self.assertEqual((row["start"], row["end"]), (rec["start"], rec["end"]))
            self.assertEqual(row["source"]["path"], v["PLACED"].relative_to(ROOT).as_posix())
            self.assertEqual(row["source"]["offset"], rec["source_offset"])
            self.assertEqual(row["source"]["body_sha256"], rec["source_body_sha256"])
            self.assertTrue(chain.compare(row)["raw_equal"])
            history = chain.chain(row)
            next(history)
            prior = next(history)
            self.assertTrue(chain.compare(prior)["raw_equal"])
            old[prior["source"]["path"].split("/")[-2]] += 1
        self.assertEqual(old, {"RE-001-node115-agy-l1-shared-relocation-fields": 72,
                               "RE-001-node115-agy-l1-shared-relocation-fields-w2": 18})

    def test_rejected_operands(self):
        nd = v["R"]["N"].Node(v["R"]["E"].Image())
        target, placed, wanted = v["uc"].load_target(), v["PLACED"].read_bytes(), v["R"]["fields"]()
        for kind in ("location", "table", "name", "unwind", "byte"):
            with self.subTest(kind=kind):
                for row in self.rows:
                    fn = copy.deepcopy(self.doc["functions"][row["compiled_body_sha256"]])
                    if kind == "unwind":
                        fn["unwind"]["cfa"] += "00"
                    elif kind == "byte":
                        fn["code"] = f"{int(fn['code'][:2], 16) ^ 1:02x}" + fn["code"][2:]
                    else:
                        for off, _, _, d in fn["fields"]:
                            if kind == "location" and v["lib"].location(d):
                                raw = bytearray.fromhex(d[1])
                                raw[16] ^= 1
                                d[1] = raw.hex()
                                break
                            if kind == "table" and d[0] == "table":
                                d[1][0] ^= 1
                                break
                            if kind == "name" and off in wanted[row["start"]]:
                                text = d[2][0][1]
                                text[1] = "78" * (len(text[1]) // 2)
                                break
                        else:
                            continue
                    with self.assertRaises((SystemExit, ValueError)):
                        v["reader"](nd, target, row, fn, placed, wanted[row["start"]])
                    break
                else:
                    self.fail(f"no {kind} control")


if __name__ == "__main__":
    unittest.main()
