"""Check the B-tree insert_recursing rebuilt for the node's [u64; 4]-keyed 376-byte value rows and its registry shard."""
import importlib.util
import json
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT/"research/work-items/RE-002-node115-btree-quad-rows"
sys.path.insert(0, str(ROOT/"tools"))
from byte_progress import load_registry  # noqa: E402
from packet_files import as_registered  # noqa: E402

# Offsets of `movabs $0x8000000000000000, reg` in insert_recursing: the Option<SplitResult> niche is the first
# niche value of the `Vec` capacity at value+0. The 8-byte immediate starts two bytes after the offset.
NICHE = (0x199, 0x473, 0x696, 0xc01)
# Offset of the 4-byte length of the entry `memcpy` of the 0x178-byte value (`mov $0x178, %edx` at +0x27).
ENTRY_COPY = 0x28


def load(name):
    spec = importlib.util.spec_from_file_location("btree_quad_rows_"+name, PACKET/(name+".py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


packet, register = load("rebuild"), load("register")


class BTreeQuadRows(unittest.TestCase):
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
        self.assertEqual([hex(r["start"]) for r in report["records"]], ["0x1cb0890", "0x4c65430"])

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

    def test_a_tagged_value_niche_is_rejected(self):
        """A tagged inner enum moves the split-result niche off the Vec capacity (a probe gave `cmp $3`)."""
        for record in self.report["records"]:
            code, rows, table = self.source(record)
            changed = bytearray(code)
            for at in NICHE:
                self.assertEqual(code[at:at+2] in (b"\x48\xbe", b"\x49\xb9"), True, hex(at))
                self.assertEqual(code[at+2:at+10], (1 << 63).to_bytes(8, "little"))
                changed[at+2:at+10] = (3).to_bytes(8, "little")
            with self.assertRaisesRegex(ValueError, "outside its relocation fields"):
                packet.compare(self.target, record["start"], bytes(changed), rows, table)

    def test_the_entry_copy_is_part_of_the_match(self):
        """The node copies the 0x178-byte value on entry; a smaller copy must not match."""
        for record in self.report["records"]:
            code, rows, table = self.source(record)
            self.assertEqual(int.from_bytes(code[ENTRY_COPY:ENTRY_COPY+4], "little"), 0x178)
            changed = code[:ENTRY_COPY]+(0x170).to_bytes(4, "little")+code[ENTRY_COPY+4:]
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
