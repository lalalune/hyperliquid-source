"""CLFLUSH/CLFLUSHOPT/CLWB (0F AE /6-/7) in the transport hpack interpreters (#115)."""
import importlib.util
import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))


def load(name):
    spec = importlib.util.spec_from_file_location(name, ROOT / "tools" / (name + ".py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class ClflushTest(unittest.TestCase):
    def check(self, mod):
        cases = [
            (b"\x0f\xae\x38", "clflush"),       # clflush [rax]
            (b"\x66\x0f\xae\x38", "clflushopt"),
            (b"\x66\x0f\xae\x30", "clwb"),      # clwb [rax]
            (b"\x0f\xae\x78\x40", "clflush"),   # clflush [rax+0x40]
            (b"\x66\x0f\xae\xb8\x00\x10\x00\x00", "clflushopt"),  # [rax+0x1000]
        ]
        for code, op in cases:
            machine = mod.Machine(object())
            machine.regs[mod.RAX] = 0x1234  # unmapped: hints never dereference
            machine.cf = machine.zf = True
            row = mod.decode(lambda va, n, c=code: (c + b"\x90" * 16)[:n], 0x1000)
            self.assertEqual(row.op, op, code.hex())
            self.assertEqual(machine.step(row), 0x1000 + len(code))
            self.assertEqual(machine.regs[mod.RAX], 0x1234)
            self.assertTrue(machine.cf and machine.zf)
        # Register operands are #UD, and the neighbouring group-15 forms
        # (fxsave /0, clwb without 66h /6) stay undecodable.
        for code in (b"\x0f\xae\xf8", b"\x66\x0f\xae\xf0",
                     b"\x0f\xae\x00", b"\x0f\xae\x30"):
            with self.assertRaises(mod.EvidenceError, msg=code.hex()):
                mod.decode(lambda va, n, c=code: (c + b"\x90" * 16)[:n], 0x1000)
        # The fences sharing 0F AE still decode.
        row = mod.decode(lambda va, n: (b"\x0f\xae\xe8" + b"\x90" * 16)[:n], 0x1000)
        self.assertEqual(row.op, "lfence")

    def test_hpack_encode(self):
        self.check(load("transport_hpack_encode_115"))

    def test_hpack_decode(self):
        self.check(load("transport_hpack_decode_115"))


if __name__ == "__main__":
    unittest.main()
