"""Check the B-tree functions rebuilt for the node's bytes::Bytes key and four-variant value rows and their registry shard."""
import importlib.util
import json
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT/"research/work-items/RE-002-node115-btree-bytes-rows"
sys.path.insert(0, str(ROOT/"tools"))
from byte_progress import load_registry  # noqa: E402
from packet_files import as_registered  # noqa: E402

# Offsets of `cmp rax, 4` immediates in insert_recursing: the Option<SplitResult> niche one past the value's last tag.
NICHE = (0x22c, 0x249, 0x5fa, 0x8ab, 0x990, 0xf10)


def load(name):
    spec = importlib.util.spec_from_file_location("btree_bytes_rows_"+name, PACKET/(name+".py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


packet, register = load("rebuild"), load("register")


class BTreeBytesRows(unittest.TestCase):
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
        self.assertEqual([hex(r["start"]) for r in report["records"]],
                         ["0x1cb18b0", "0x26dcb60", "0x34b9ef0", "0x370e350", "0x4c4b110", "0x51eea50"])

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

    def test_a_three_variant_value_is_rejected(self):
        """A value enum with three variants moves the niche to 3; that body must not match."""
        for record in self.report["records"]:
            code, rows, table = self.source(record)
            if len(code) != 5408:
                continue
            self.assertTrue(all(code[i] == 4 for i in NICHE))
            changed = bytearray(code)
            for i in NICHE:
                changed[i] = 3
            with self.assertRaisesRegex(ValueError, "outside its relocation fields"):
                packet.compare(self.target, record["start"], bytes(changed), rows, table)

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
