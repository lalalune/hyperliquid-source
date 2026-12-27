"""Check the B-tree insert_entry rebuilt for the node's tagged 16-byte key and 0x38-byte value rows and its shard."""
import importlib.util
import json
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT/"research/work-items/RE-002-node115-btree-tag-rows"
sys.path.insert(0, str(ROOT/"tools"))
from byte_progress import load_registry  # noqa: E402
sys.path.insert(0, str(Path(__file__).resolve().parent))  # tests/, for replaced_rows
from replaced_rows import DEPENDENCY_WAVES, unfilled  # noqa: E402

# `cmpq $0x0, 0x18(%rsi)`: the handle of the VacantEntry is at +0x18 (the displacement byte is the fourth).
HANDLE = 0x14
# `leaq 0x10(%r14), %r8`: the dormant map reference is at +0x10, after the 16-byte key at +0.
MAP = 0x3d
# `movl $0x328, %edi`: the leaf size; an alignment-16 key (u128) gives 0x330.
LEAF = 0x71


def load(name):
    spec = importlib.util.spec_from_file_location("btree_tag_rows_"+name, PACKET/(name+".py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


packet, register = load("rebuild"), load("register")


class BTreeTagRows(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.report = json.loads((PACKET/"records.json").read_bytes())
        cls.code = (PACKET/"bodies.bin").read_bytes()
        cls.target = packet.insert.Target()

    def source(self, record):
        row = self.report["functions"][record["function"]]
        code = self.code[row["source_offset"]:row["source_offset"]+row["length"]]
        return code, row["relocations"], bytes.fromhex(row["exception_table"])

    def rejected(self, record, at, old, new):
        code, rows, table = self.source(record)
        self.assertEqual(code[at:at+len(old)], old, hex(at))
        changed = code[:at]+new+code[at+len(new):]
        with self.assertRaisesRegex(ValueError, "outside its relocation fields"):
            packet.compare(self.target, record["start"], changed, rows, table)

    def test_replay_reproduces_the_packet(self):
        report, code = packet.run()
        self.assertEqual(report, self.report)
        self.assertEqual(code, self.code)
        self.assertEqual([hex(r["start"]) for r in report["records"]], ["0x3709690"])

    def test_the_two_value_drops_resolve_to_two_node_copies(self):
        """The probe emits two copies of the value drop, like the node's 0x34a49c0 and 0x36d2310."""
        drops = {o["destination"] for r in self.report["records"] for o in r["operands"]
                 if o.get("destination") in ("0x34a49c0", "0x36d2310")}
        self.assertEqual(drops, {"0x34a49c0", "0x36d2310"})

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

    def test_other_entry_layouts_are_rejected(self):
        """A key without a leading niche puts the map reference first (handle at +0x10, map at +0); u128 keys align 16."""
        for record in self.report["records"]:
            self.rejected(record, HANDLE, bytes.fromhex("48837e1800"), bytes.fromhex("48837e1000"))
            self.rejected(record, MAP, bytes.fromhex("4d8d4610"), bytes.fromhex("4d8d4600"))
            self.rejected(record, LEAF, bytes.fromhex("bf28030000"), bytes.fromhex("bf30030000"))

    def test_every_body_keeps_enough_unmasked_bytes(self):
        for row in self.report["functions"]:
            self.assertGreaterEqual(row["length"]-4*len(row["relocations"]), packet.UNMASKED)

    def test_the_shard_is_current(self):
        rows = {w["id"]: unfilled(w, DEPENDENCY_WAVES) for w in load_registry(ROOT)["windows"]}
        for row in register.windows(ROOT):
            self.assertEqual(rows[row["id"]], row)


if __name__ == "__main__":
    unittest.main()
