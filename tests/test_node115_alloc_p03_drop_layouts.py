"""Check the row-layout functions whose element layouts were read from node drop code, their constants and the registry shard that uses them."""
import importlib.util
import json
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT/"research/work-items/RE-002-node115-alloc-p03-drop-layouts"
sys.path.insert(0, str(ROOT/"tools"))
from byte_progress import load_registry  # noqa: E402


def load(name):
    spec = importlib.util.spec_from_file_location("alloc_p03_drops_"+name, PACKET/(name+".py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


packet, register = load("rebuild"), load("register")


class AllocP03DropLayouts(unittest.TestCase):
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

    def test_one_changed_byte_or_table_is_rejected(self):
        for record in self.report["records"][::9]:
            code, rows, table = self.source(record)
            masked = {i for r in rows for i in range(r["offset"], r["offset"]+4)}
            at = max(i for i in range(len(code)) if i not in masked)
            changed = code[:at]+bytes([code[at] ^ 1])+code[at+1:]
            packet.compare(self.target, record["start"], code, rows, table)
            with self.assertRaisesRegex(ValueError, "outside its relocation fields"):
                packet.compare(self.target, record["start"], changed, rows, table)
            with self.assertRaisesRegex(ValueError, "exception table"):
                packet.compare(self.target, record["start"], code, rows, table[:-1]+b"\x7e" if table else b"\x7e")

    def test_every_body_keeps_enough_unmasked_bytes(self):
        for row in self.report["functions"]:
            self.assertGreaterEqual(row["length"]-4*len(row["relocations"]), packet.UNMASKED)

    def test_windows_do_not_overlap(self):
        ends = [(r["start"], r["end"]) for r in self.report["records"]]
        self.assertTrue(all(a[1] <= b[0] for a, b in zip(ends, ends[1:])))

    def test_the_shard_is_current(self):
        rows = {w["id"]: w for w in load_registry(ROOT)["windows"]}
        for row in register.windows(ROOT):
            live = rows[row["id"]]
            orig = live
            while isinstance(orig.get("prior_candidate"), dict) and PACKET.name not in str(orig.get("evidence", "")):
                orig = orig["prior_candidate"]
            self.assertEqual((live["id"], live["start"], live["end"], live["target_body_sha256"]),
                             (row["id"], row["start"], row["end"], row["target_body_sha256"]))
            self.assertEqual(orig, row)


if __name__ == "__main__":
    unittest.main()
