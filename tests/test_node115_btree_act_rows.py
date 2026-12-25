"""Check the B-tree insert_recursing rebuilt for the node's zero-sized-key 0x110-byte value rows and its registry shard."""
import importlib.util
import json
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT/"research/work-items/RE-002-node115-btree-act-rows"
sys.path.insert(0, str(ROOT/"tools"))
from byte_progress import load_registry  # noqa: E402
from packet_files import as_registered  # noqa: E402

# Offsets of `cmpq $0x87, 0x8(%rsp)` in insert_recursing: the Option<SplitResult> niche is one past the value's
# None tag 0x86 in its first word. The 4-byte immediate starts five bytes after the offset.
NICHE = (0x25a, 0x68c)
# Offset of the 4-byte length of the entry `memcpy` of the 0x110-byte value (`mov $0x110, %edx` at +0x25).
ENTRY_COPY = 0x26
SIZE = 0x110


def load(name):
    spec = importlib.util.spec_from_file_location("btree_act_rows_"+name, PACKET/(name+".py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


packet, register = load("rebuild"), load("register")


class BTreeActRows(unittest.TestCase):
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
        self.assertEqual([hex(r["start"]) for r in report["records"]], ["0x1c9f620", "0x4c84080"])

    def test_changed_bytes_or_tables_are_rejected(self):
        for record in self.report["records"]:
            code, rows, table = self.source(record)
            masked = {i for r in rows for i in range(r["offset"], r["offset"]+4)}
            packet.compare(self.target, record["start"], code, rows, table)
            free = [i for i in range(len(code)) if i not in masked]
            for at in free[::max(1, len(free)//16)]:
                changed = code[:at]+bytes([code[at] ^ 1])+code[at+1:]
                with self.assertRaisesRegex(ValueError, "outside its relocation fields"):
                    packet.compare(self.target, record["start"], changed, rows, table)
            with self.assertRaisesRegex(ValueError, "exception table"):
                packet.compare(self.target, record["start"], code, rows, table[:-1]+b"\x7e" if table else b"\x7e")

    def test_another_niche_is_rejected(self):
        """The split-result niche 0x87 fixes the None tag 0x86; a value with one variant fewer (0x86) must not match."""
        for record in self.report["records"]:
            code, rows, table = self.source(record)
            changed = bytearray(code)
            for at in NICHE:
                self.assertEqual(code[at:at+5], bytes.fromhex("48817c2408"), hex(at))
                self.assertEqual(code[at+5:at+9], (0x87).to_bytes(4, "little"))
                changed[at+5:at+9] = (0x86).to_bytes(4, "little")
            with self.assertRaisesRegex(ValueError, "outside its relocation fields"):
                packet.compare(self.target, record["start"], bytes(changed), rows, table)

    def test_the_entry_copy_is_part_of_the_match(self):
        """The node copies the 0x110-byte value on entry; a smaller copy must not match."""
        for record in self.report["records"]:
            code, rows, table = self.source(record)
            self.assertEqual(int.from_bytes(code[ENTRY_COPY:ENTRY_COPY+4], "little"), SIZE)
            changed = code[:ENTRY_COPY]+(SIZE-8).to_bytes(4, "little")+code[ENTRY_COPY+4:]
            with self.assertRaisesRegex(ValueError, "outside its relocation fields"):
                packet.compare(self.target, record["start"], changed, rows, table)

    def test_every_body_keeps_enough_unmasked_bytes(self):
        for row in self.report["functions"]:
            self.assertGreaterEqual(row["length"]-4*len(row["relocations"]), packet.UNMASKED)

    def test_windows_do_not_overlap(self):
        ends = [(r["start"], r["end"]) for r in self.report["records"]]
        self.assertTrue(all(a[1] <= b[0] for a, b in zip(ends, ends[1:])))

    def test_the_shard_is_current(self):
        rows = {w["id"]: w for w in as_registered(load_registry(ROOT)["windows"], PACKET.name)}
        for row in register.windows(ROOT):
            self.assertEqual(rows[row["id"]], row)


if __name__ == "__main__":
    unittest.main()
