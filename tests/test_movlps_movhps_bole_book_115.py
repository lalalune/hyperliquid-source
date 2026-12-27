import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import bole_index_writer_115  # noqa: E402
import book_insert_ring_115  # noqa: E402

MODULES = (bole_index_writer_115, book_insert_ring_115)
RCX = 1
MEM = 0x1122334455667788


class StubMemory:
    def read(self, addr, count):
        assert count == 8
        return MEM


def decode(module, hex_bytes):
    data = bytes.fromhex(hex_bytes) + b"\x00" * 8
    return module.decode(lambda va, count: data[:count], 0)


def run(module, hex_bytes, xmm0, xmm1=0):
    machine = module.Machine.__new__(module.Machine)
    machine.regs = [0] * 16
    machine.xmm = [0] * 16
    machine.xmm[0] = xmm0
    machine.xmm[1] = xmm1
    machine.memory = StubMemory()
    machine.step(decode(module, hex_bytes))
    return machine


class MovlpsMovhpsTests(unittest.TestCase):
    def test_decode_memory_and_register_forms(self):
        for module in MODULES:
            # movlps/movhlps/movhps/movlhps xmm0, [rcx]/xmm1
            # (gcc+objdump encodings)
            for hex_bytes, op in (("0f1201", "movlps"),
                                  ("0f12c1", "movhlps"),
                                  ("0f1601", "movhps"),
                                  ("0f16c1", "movlhps")):
                row = decode(module, hex_bytes)
                self.assertEqual((row.op, row.size, row.width, row.a),
                                 (op, 3, 8, ("x", 0)))
            self.assertEqual(decode(module, "0f12c1").b, ("x", 1))
            self.assertEqual(decode(module, "0f16c1").b, ("x", 1))
            # 66/F2/F3 forms are movlpd/movddup/movsldup/movshdup,
            # different instructions: they stay undecodable here.
            for bad in ("660f1201", "660f1601", "f20f1201",
                        "f30f12c1", "f30f16c1"):
                with self.assertRaises(module.EvidenceError):
                    decode(module, bad)

    def test_execute_low_half_forms_preserve_high_half(self):
        for module in MODULES:
            machine = run(module, "0f1201",
                          0xAABBCCDDEEFF00112233445566778899)
            self.assertEqual(machine.xmm[0],
                             0xAABBCCDDEEFF00111122334455667788)
            machine = run(module, "0f12c1",
                          0xAABBCCDDEEFF00112233445566778899,
                          xmm1=0x01020304050607081112131415161718)
            self.assertEqual(machine.xmm[0],
                             0xAABBCCDDEEFF00110102030405060708)

    def test_execute_high_half_forms_preserve_low_half(self):
        for module in MODULES:
            machine = run(module, "0f1601",
                          0xAABBCCDDEEFF00112233445566778899)
            self.assertEqual(machine.xmm[0],
                             0x11223344556677882233445566778899)
            machine = run(module, "0f16c1",
                          0xAABBCCDDEEFF00112233445566778899,
                          xmm1=0x01020304050607081112131415161718)
            self.assertEqual(machine.xmm[0],
                             0x11121314151617182233445566778899)


if __name__ == "__main__":
    unittest.main()
