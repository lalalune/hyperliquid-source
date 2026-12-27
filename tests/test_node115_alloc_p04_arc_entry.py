"""Check the alloc-p04 VacantEntry<[u8; 32], Arc<T>>::insert_entry rebuild (two crates) and its registry row."""
import importlib.util
import json
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT/"research/work-items/RE-002-node115-alloc-p04-arc-entry"
sys.path.insert(0, str(ROOT/"tools"))
from byte_progress import load_registry  # noqa: E402
sys.path.insert(0, str(Path(__file__).resolve().parent))  # tests/, for replaced_rows
from replaced_rows import DEPENDENCY_WAVES, unfilled  # noqa: E402
spec = importlib.util.spec_from_file_location("alloc_p04_arc_entry", PACKET/"rebuild.py")
packet = importlib.util.module_from_spec(spec)
spec.loader.exec_module(packet)
rows = packet.rows


class AllocP04ArcEntry(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.report = json.loads((PACKET/"records.json").read_bytes())
        cls.code = (PACKET/"bodies.bin").read_bytes()
        cls.target = rows.insert.Target()

    def test_replay_reproduces_the_packet(self):
        report, code = rows.run()
        self.assertEqual(report, self.report)
        self.assertEqual(code, self.code)
        self.assertEqual(report["totals"], dict(functions=1, windows=1, bytes=383, relocation_fields=11))

    def test_one_changed_byte_is_rejected(self):
        row = self.report["functions"][0]
        code = self.code[row["source_offset"]:row["source_offset"]+row["length"]]
        table = bytes.fromhex(row["exception_table"])
        masked = {i for r in row["relocations"] for i in range(r["offset"], r["offset"]+4)}
        rows.compare(self.target, 0x51f01c0, code, row["relocations"], table)
        for at in (0, max(i for i in range(len(code)) if i not in masked)):
            changed = code[:at]+bytes([code[at] ^ 1])+code[at+1:]
            with self.assertRaisesRegex(ValueError, "outside its relocation fields"):
                rows.compare(self.target, 0x51f01c0, changed, row["relocations"], table)

    def test_drop_slow_is_called_through_the_got(self):
        record = self.report["records"][0]
        self.assertEqual((record["start"], record["end"]), (0x51f01c0, 0x51f033f))
        row = self.report["functions"][0]
        self.assertEqual(row["kind"], "insert_entry")
        self.assertIn("11VacantEntry", row["symbol"])
        self.assertIn("12arc_entry_up5Inner", row["symbol"])
        slow = [o for o in record["operands"] if o.get("destination") == "0x5a8e7c0"]
        self.assertEqual([o["slot"] for o in slow], ["0x64e4cb8", "0x64e4cb8"])
        self.assertEqual(record["operands"][0], dict(offset=98, destination="0x4c5e3f0"))

    def test_registry_row_uses_the_packet(self):
        found = [unfilled(w, DEPENDENCY_WAVES) for w in load_registry(ROOT)["windows"]
                 if w["target"] == "node115" and w["start"] == 0x51f01c0]
        self.assertEqual(len(found), 1)
        self.assertEqual((found[0]["end"], found[0]["dependency"]), (0x51f033f, "rust-alloc"))
        self.assertIn(PACKET.name, found[0]["evidence"])


if __name__ == "__main__":
    unittest.main()
