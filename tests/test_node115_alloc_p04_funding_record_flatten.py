"""Check the alloc-p04 funding record flattening rebuild (FlatMap<IntoIter<Settlement>, Vec<Record>>) and its registry rows."""
import importlib.util
import json
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT/"research/work-items/RE-002-node115-alloc-p04-funding-record-flatten"
sys.path.insert(0, str(ROOT/"tools"))
from byte_progress import load_registry  # noqa: E402
sys.path.insert(0, str(ROOT/"tests"))
from replaced_rows import unfilled  # noqa: E402
spec = importlib.util.spec_from_file_location("alloc_p04_funding_record_flatten", PACKET/"rebuild.py")
packet = importlib.util.module_from_spec(spec)
spec.loader.exec_module(packet)
rows = packet.rows
WINDOWS = {0x3d6fbe0: (0x3d6ff82, "from_iter"), 0x3d73d00: (0x3d73f14, "flatmap_next")}


class AllocP04FundingRecordFlatten(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.report = json.loads((PACKET/"records.json").read_bytes())
        cls.code = (PACKET/"bodies.bin").read_bytes()
        cls.target = rows.insert.Target()

    def test_replay_reproduces_the_packet(self):
        report, code = rows.run()
        self.assertEqual(report, self.report)
        self.assertEqual(code, self.code)
        self.assertEqual(report["totals"], dict(functions=2, windows=2, bytes=1462, relocation_fields=16))

    def test_extents_and_kinds(self):
        found = {r["start"]: (r["end"], self.report["functions"][r["function"]]["kind"]) for r in self.report["records"]}
        self.assertEqual(found, WINDOWS)
        for row in self.report["functions"]:
            self.assertIn("10Settlement", row["symbol"])
            self.assertIn("6Record", row["symbol"])

    def test_one_changed_byte_is_rejected(self):
        for record in self.report["records"]:
            row = self.report["functions"][record["function"]]
            code = self.code[row["source_offset"]:row["source_offset"]+row["length"]]
            table = bytes.fromhex(row["exception_table"])
            masked = {i for r in row["relocations"] for i in range(r["offset"], r["offset"]+4)}
            rows.compare(self.target, record["start"], code, row["relocations"], table)
            for at in (0, max(i for i in range(len(code)) if i not in masked)):
                changed = code[:at]+bytes([code[at] ^ 1])+code[at+1:]
                with self.assertRaisesRegex(ValueError, "outside its relocation fields"):
                    rows.compare(self.target, record["start"], changed, row["relocations"], table)

    def test_from_iter_calls_the_flatmap_step_and_drop(self):
        record = next(r for r in self.report["records"] if r["start"] == 0x3d6fbe0)
        destinations = [o["destination"] for o in record["operands"]]
        self.assertEqual(destinations.count("0x3d73d00"), 3)
        self.assertIn("0x3d8e4e0", destinations)
        self.assertIn("0x43bd910", destinations)

    def test_registry_rows_use_the_packet(self):
        windows = [w for w in load_registry(ROOT)["windows"] if w["target"] == "node115"]
        for start, (end, _) in WINDOWS.items():
            found = [w for w in windows if w["start"] < end and start < w["end"]]
            self.assertEqual(len(found), 1)
            self.assertEqual((found[0]["start"], found[0]["end"]), (start, end))
            dep = "rust-core" if start == 0x3d73d00 else "rust-alloc"
            self.assertEqual((found[0]["component"], found[0]["dependency"]), ("exchange", dep))
            self.assertIn(PACKET.name, unfilled(found[0])["evidence"])


if __name__ == "__main__":
    unittest.main()
