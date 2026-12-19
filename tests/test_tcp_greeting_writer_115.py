"""Check the independently rebuilt #115 greeting, including genuine ELF mutations."""
import json
from pathlib import Path
import runpy
import struct
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-005-i3907-tcp-greeting-writer"
V = runpy.run_path(str(PACKET / "verify.py"))


class GreetingWriter(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.image = V["unwind"].load_target()
        (ROOT / "work").mkdir(exist_ok=True)
        with tempfile.TemporaryDirectory(dir=ROOT / "work") as tmp:
            cls.obj = V["build"](Path(tmp))
        _, cls.section, _, _ = V["function"](cls.obj, "write_greeting")

    def test_registered_bytes(self):
        placed, report = V["inspect"](self.image, self.obj)
        self.assertEqual(placed, (PACKET / "placed.bin").read_bytes())
        self.assertEqual(report, json.loads((PACKET / "records.json").read_bytes()))
        self.assertEqual(report["writer"]["raw_equal_bytes"], 236)
        self.assertEqual(len(placed), 248)
        index = json.loads((ROOT / "research/byte-windows.json").read_bytes())
        shard = "research/byte-windows/serialization-i3907-tcp-greeting.json"
        self.assertIn(shard, index["shards"])
        row, = json.loads((ROOT / shard).read_bytes())["windows"]
        self.assertEqual((row["start"], row["end"]), (0x2CD8270, 0x2CD8368))
        self.assertEqual(row["source"]["body_sha256"], report["writer"]["placed_sha256"])
        self.assertIsNone(row["relocations"])
        for path in (row["source"]["path"], row["evidence"]):
            self.assertEqual(index["evidence_sha256"][path], V["digest"]((ROOT / path).read_bytes()))

    def reject_flip(self, at, reason):
        copy = bytearray(self.obj.data)
        copy[at] ^= 1
        with self.assertRaisesRegex(ValueError, reason):
            V["inspect"](self.image, V["unwind"].Object(bytes(copy)))

    def test_writer_bytes(self):
        start = self.obj.sh[self.section][4]
        # Three capacity branches, group source, live ID, success tag, pointer reload.
        for offset in (0x18, 0x34, 0x43, 0x2C, 0x48, 0x53, 0xBD):
            with self.subTest(offset=offset):
                self.reject_flip(start + offset, "placed body")
        self.reject_flip(start + 0x7C, "call opcode")
        self.reject_flip(start + 0x7D, "nonzero compiler field")

    def test_writer_relocations(self):
        first = self.obj.rela[self.section][4]
        # Change r_offset, r_type, and r_addend independently.
        self.reject_flip(first, "relocation offsets")
        self.reject_flip(first + 8, "relocation identity")
        self.reject_flip(first + 16, "relocation identity")

    def test_wrong_reserve_symbol(self):
        # A real local code symbol with the same relocation width is still
        # the wrong binding, even if we could fill in the right displacement.
        _, reserve, _, _ = V["function"](self.obj, "7reserve21do_reserve_and_handle")
        _, finish_symbol, _ = self.obj.relocations(reserve)[96]
        copy = bytearray(self.obj.data)
        struct.pack_into("<I", copy, self.obj.rela[self.section][4] + 12, finish_symbol)
        with self.assertRaisesRegex(ValueError, "relocation identity"):
            V["inspect"](self.image, V["unwind"].Object(bytes(copy)))

    def test_reserve_and_unwind(self):
        _, reserve, _, _ = V["function"](self.obj, "7reserve21do_reserve_and_handle")
        self.reject_flip(self.obj.sh[reserve][4] + 0x2D, "placed body")
        # The FDE range follows the relocated start field, not a code operand.
        eh, = [i for i in range(len(self.obj.sh)) if self.obj.section_name(i) == ".eh_frame"]
        start, = [at for at, rel in self.obj.relocations(eh).items()
                  if self.obj.place(rel) == (self.section, 0)]
        length = self.obj.sh[eh][4] + start + 4
        self.assertEqual(struct.unpack_from("<I", self.obj.data, length)[0], 248)
        self.reject_flip(length, "unwind record")


if __name__ == "__main__":
    unittest.main()
