import copy
import importlib.util
import io
import json
from pathlib import Path
import struct
import unittest

from elftools.elf.elffile import ELFFile

PACKET = Path(__file__).resolve().parents[1] / "research/work-items/RE-005-i3912-order-type-field"
spec = importlib.util.spec_from_file_location("order_type_field", PACKET / "replay.py")
model = importlib.util.module_from_spec(spec)
spec.loader.exec_module(model)
match = model.readers.match


class OrderTypeFieldTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.proof = json.loads((PACKET / "records.json").read_bytes())
        cls.image = model.readers.Image()
        cls.rows = [(cls.proof["models"][r["model"]], r["start"],
                     cls.image.read(r["start"], r["end"] - r["start"], ".text")) for r in cls.proof["records"]]

    def test_replay(self):
        self.assertEqual(model.base.replay(self.proof["models"], self.image), self.proof)
        self.assertEqual((PACKET / "bodies.bin").read_bytes().hex(), "".join(m["body"] for m in self.proof["models"]))
        self.assertEqual([(s, len(c)) for _, s, c in self.rows], [(0x25120e0, 686), (0x25125d0, 695)])

    def test_reject_changed_bytes(self):
        for m, start, code in self.rows:
            masked = {f["offset"]+j for f in m["fields"] for j in range(4)}
            for at in set(range(len(code))) - masked:
                bad = code[:at] + bytes([code[at] ^ 1]) + code[at+1:]
                self.assertIsNone(match(m, bad, start, self.image))

    def test_reject_shifted_operands(self):
        for m, start, code in self.rows:
            for f in m["fields"]:
                value, = struct.unpack_from("<i", code, f["offset"])
                bad = bytearray(code)
                struct.pack_into("<i", bad, f["offset"], value + 1)
                found = match(dict(m, fields=[f], body=bytes(bad).hex()), bytes(bad), start, self.image)
                if f.get("role") == "_Unwind_Resume":
                    # An import stub has no frame record, so the reader only reports the address.
                    self.assertNotEqual(found, [("_Unwind_Resume", self.stub())])
                else:
                    self.assertIsNone(found, f)

    def stub(self):
        """The import stub that jumps through the slot of `_Unwind_Resume`."""
        elf = ELFFile(io.BytesIO(self.image.data))
        relocations, symbols = elf.get_section_by_name(".rela.plt"), elf.get_section_by_name(".dynsym")
        slot, = [r["r_offset"] for r in relocations.iter_relocations()
                 if symbols.get_symbol(r["r_info_sym"]).name == "_Unwind_Resume"]
        plt = elf.get_section_by_name(".plt")
        code, base = plt.data(), plt["sh_addr"]
        at, = [n for n in range(0, len(code), 16) if code[n:n+2] == b"\xff\x25"
               and base + n + 6 + struct.unpack_from("<i", code, n + 2)[0] == slot]
        return base + at

    def test_import_stub(self):
        call, = [c for c in self.proof["calls"] if c["role"] == "_Unwind_Resume"]
        self.assertEqual(call["target"], self.stub())

    def test_reject_other_frame(self):
        for n in range(2):
            models = copy.deepcopy(self.proof["models"])
            frame = bytearray.fromhex(models[n]["frame"])
            frame[len(frame)//2] ^= 1
            models[n]["frame"] = frame.hex()
            with self.assertRaises(ValueError):
                model.base.replay(models, self.image)

    def test_reject_other_names(self):
        for m, start, code in self.rows:
            for name in (b"tif", b"Tif", b"limit", b"trigger"):
                field, = [f for f in m["fields"] if f.get("bytes") == name.hex()]
                other = dict(m, fields=[dict(f, bytes=(b"x" + name[1:]).hex()) if f is field else f for f in m["fields"]])
                self.assertIsNone(match(other, code, start, self.image))
            table, = [f for f in m["fields"] if "words" in f]
            words = table["words"]
            other = dict(m, fields=[dict(f, words=[words[1], words[0], *words[2:]]) if f is table else f for f in m["fields"]])
            self.assertIsNone(match(other, code, start, self.image))

    def test_reject_changed_exception_table(self):
        for n in range(2):
            models = copy.deepcopy(self.proof["models"])
            table = bytearray.fromhex(models[n]["lsda"])
            table[-1] ^= 1
            models[n]["lsda"] = table.hex()
            with self.assertRaises(ValueError):
                model.base.replay(models, self.image)

    def test_reject_exchanged_errors(self):
        a, b = copy.deepcopy(self.proof["models"])
        a["role"], b["role"], a["kind"], b["kind"] = b["role"], a["role"], b["kind"], a["kind"]
        with self.assertRaises(ValueError):
            model.base.replay([a, b], self.image)

    def test_locked_dependencies_are_vendored(self):
        self.assertNotIn("registry+", (PACKET / "Cargo.lock").read_text())


if __name__ == "__main__":
    unittest.main()
