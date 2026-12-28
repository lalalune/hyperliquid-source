"""RE-012 #3927. Compare the cleanup graph within a single freeze writer build."""
from copy import deepcopy
from hashlib import sha256
import json
from pathlib import Path
import runpy
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-012-i3927-freeze-cleanups"


class FreezeCleanups115(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.v = runpy.run_path(str(PACKET/"verify.py"))
        cls.image = cls.v["uc"].load_target()
        cls.records = json.loads((PACKET/"compiler.json").read_bytes())

    def test_replay(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-012-i3927-freeze-cleanups/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'build.sh', 'compiler.json', 'offline.log', 'owners.rs', 'placed.bin', 'records.json', 'verify.py'])
        for line in (PACKET/"MANIFEST.sha256").read_text().splitlines():
            checksum, name = line.split(None, 1)
            self.assertEqual(sha256((PACKET/name).read_bytes()).hexdigest(), checksum, name)
        result, placed = self.v["compare"](self.image, self.records)
        self.assertEqual(placed, (PACKET/"placed.bin").read_bytes())
        self.assertEqual(result, json.loads((PACKET/"records.json").read_bytes()))
        self.assertEqual((len(result["functions"]), len(placed)), (13, 2276))
        self.assertEqual(result["writer"]["unwind_differences"], ["range", "cfa", "lsda"])

    def test_swapped_history_vectors(self):
        bad = deepcopy(self.records)
        a, b = [f for f in bad["history"]["fields"] if "3At8" in f["symbol"]]
        a["symbol"], b["symbol"] = b["symbol"], a["symbol"]
        with self.assertRaisesRegex(ValueError, "history placed"):
            self.v["compare"](self.image, bad)

    def test_nested_rows(self):
        bad = deepcopy(self.records)
        bad["reply"]["cases"][0] += 1
        with self.assertRaisesRegex(ValueError, "dispatch table"):
            self.v["compare"](self.image, bad)
        bad = deepcopy(self.records)
        bad["batch"]["unwind"]["lsda"] = ""
        with self.assertRaisesRegex(ValueError, "batch extent or unwind"):
            self.v["compare"](self.image, bad)

    def test_wrong_writer_edge(self):
        bad = deepcopy(self.records)
        timed, = [f for f in bad["writer"]["fields"] if "7Outcomedd" in f["symbol"]]
        timed["symbol"] = bad["outcome"]["name"]
        with self.assertRaisesRegex(ValueError, "writer edge"):
            self.v["compare"](self.image, bad)

    def test_bad_field_and_code(self):
        bad = deepcopy(self.records)
        bad["saved"]["fields"][0]["addend"] = 0
        with self.assertRaisesRegex(ValueError, "invalid rel32"):
            self.v["compare"](self.image, bad)
        bad = deepcopy(self.records)
        body = bytearray.fromhex(bad["request"]["body"])
        body[0] ^= 1
        bad["request"]["body"] = body.hex()
        with self.assertRaisesRegex(ValueError, "request placed"):
            self.v["compare"](self.image, bad)
