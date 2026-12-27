"""Check the rebuilt copies of wrapped L1Map rows, their constants and the registry rows that use them."""
import importlib.util
import json
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT/"research/work-items/RE-001-node115-alt-l1map-wrapped-copies"
sys.path.insert(0, str(ROOT/"tools"))
from byte_progress import load_registry  # noqa: E402
from packet_files import as_registered  # noqa: E402
spec = importlib.util.spec_from_file_location("l1map_wrapped_copies", PACKET/"rebuild.py")
packet = importlib.util.module_from_spec(spec)
spec.loader.exec_module(packet)


class WrappedCopies(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.report = json.loads((PACKET/"records.json").read_bytes())
        cls.code = (PACKET/"bodies.bin").read_bytes()
        cls.target = packet.insert.Target()

    def source(self, record):
        row = self.report["functions"][record["function"]]
        code = self.code[row["source_offset"]:row["source_offset"]+row["length"]]
        return code, row["relocations"], bytes.fromhex(row["exception_table"])

    def test_replay_reproduces_the_packet(self):
        report, code = packet.run()
        self.assertEqual(report, self.report)
        self.assertEqual(code, self.code)
        self.assertGreaterEqual(report["totals"]["windows"], 48)

    def test_changes_are_rejected(self):
        for index in range(len(self.report["functions"])):
            record = next(r for r in self.report["records"] if r["function"] == index)
            code, rows, table = self.source(record)
            masked = {i for r in rows for i in range(r["offset"], r["offset"]+4)}
            at = max(i for i in range(len(code)) if i not in masked)
            changed = code[:at]+bytes([code[at] ^ 1])+code[at+1:]
            with self.assertRaisesRegex(ValueError, "outside its relocation fields"):
                packet.compare(self.target, record["start"], changed, rows, table)
            with self.assertRaisesRegex(ValueError, "exception table"):
                packet.compare(self.target, record["start"], code, rows, table[:-1]+b"\x7e" if table else b"\x7e")
            for i, row in enumerate(rows):
                if "path" in row.get("constant", ()):
                    other = {**row, "constant": {**row["constant"], "line": row["constant"]["line"]+1}}
                    with self.assertRaises(ValueError):
                        packet.compare(self.target, record["start"], code, [*rows[:i], other, *rows[i+1:]], table)
                    break

    def test_windows_do_not_overlap(self):
        ends = [(r["start"], r["end"]) for r in self.report["records"]]
        self.assertTrue(all(a[1] <= b[0] for a, b in zip(ends, ends[1:])))

    def test_registry_rows_use_the_packet(self):
        starts = {r["start"] for r in self.report["records"]}
        rows = [w for w in load_registry(ROOT)["windows"] if w["target"] == "node115" and w["start"] in starts]
        rows = {w["start"]: w for w in as_registered(rows, PACKET.name)}
        own = 0
        for i, record in enumerate(self.report["records"]):
            row = rows[record["start"]]
            self.assertEqual(row["end"], record["end"])
            if row["source"]["path"].startswith(str(PACKET.relative_to(ROOT))):
                own += 1
                self.assertEqual(row["relocations"]["pointer"], ["records", i, "relocations"])
                self.assertEqual(row["source"]["offset"], record["source_offset"])
        self.assertGreater(own, 0)


if __name__ == "__main__":
    unittest.main()
