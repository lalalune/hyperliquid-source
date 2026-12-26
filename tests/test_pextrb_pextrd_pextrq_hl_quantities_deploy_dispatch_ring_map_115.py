#!/usr/bin/env python3
"""PEXTRB/PEXTRD/PEXTRQ (66 0F 3A 14/16) in two hl-quantities #115 tools.

Both interpreters decode and execute the insert sibling PINSRW
(66 0F C4), but the SSE4.1 extract forms fell through to
"undecodable opcode 0xf". PEXTRB extracts one byte lane
(imm8[3:0]) to r32 (zero-extended) or m8, PEXTRD one dword lane
(imm8[1:0]) to r32/m32 and PEXTRQ (REX.W) one qword lane
(imm8[0]) to r64/m64. The xmm source and EFLAGS are untouched.
"""
import importlib.util
import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))


def load(name):
    spec = importlib.util.spec_from_file_location(
        name, ROOT / "tools" / (name + ".py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


MODULES = [load("hl_quantities_deploy_dispatch_115"),
           load("hl_quantities_ring_map_115")]
# Byte lanes 0x00..0x0f, so every lane value names its index.
XMM1 = int.from_bytes(bytes(range(16)), "little")


def run(module, code, mem=False):
    insn = module.decode(lambda va, n: code + b"\x90" * 16, 0x1000)
    machine = module.Machine(None)
    machine.xmm[1] = XMM1
    machine.xmm[9] = XMM1
    machine.regs[0] = 0xDEADBEEFCAFEBABE
    machine.regs[2] = 0xDEADBEEFCAFEBABE
    machine.cf = machine.zf = machine.sf = True
    machine.of = machine.pf = False
    if mem:
        machine.regs[0] = module.HEAP_BASE
        machine.memory.put_bytes(module.HEAP_BASE, b"\xaa" * 16)
    machine.step(insn)
    return machine, insn


class PextrTest(unittest.TestCase):
    def test_sibling_pinsrw_runs(self):
        for module in MODULES:
            # 66 0f c4 ca 01 = pinsrw xmm1, edx, 1
            m, insn = run(module, bytes.fromhex("660fc4ca01"))
            self.assertEqual(insn.op, "pinsrw")
            self.assertEqual((m.xmm[1] >> 16) & 0xFFFF, 0xBABE)

    def test_pextrb_register_zero_extends(self):
        for module in MODULES:
            # 66 0f 3a 14 c8 05 = pextrb eax, xmm1, 5
            m, insn = run(module, bytes.fromhex("660f3a14c805"))
            self.assertEqual((insn.op, insn.width), ("pextrb", 4))
            self.assertEqual(m.regs[0], 5)
            # imm8 high bits are ignored: lane 0x15 & 15 == 5.
            m, _ = run(module, bytes.fromhex("660f3a14c815"))
            self.assertEqual(m.regs[0], 5)
            # 66 44 0f 3a 14 c8 0f = pextrb eax, xmm9, 15 (REX.R)
            m, insn = run(module, bytes.fromhex("66440f3a14c80f"))
            self.assertEqual(insn.b, ("x", 9))
            self.assertEqual(m.regs[0], 15)
            self.assertEqual(m.xmm[1], XMM1)
            self.assertTrue(m.cf and m.zf and m.sf)
            self.assertFalse(m.of or m.pf)

    def test_pextrd_pextrq_register(self):
        for module in MODULES:
            # 66 0f 3a 16 c8 01 = pextrd eax, xmm1, 1
            m, insn = run(module, bytes.fromhex("660f3a16c801"))
            self.assertEqual((insn.op, insn.width), ("pextrd", 4))
            self.assertEqual(m.regs[0], 0x07060504)
            # 66 48 0f 3a 16 c8 01 = pextrq rax, xmm1, 1
            m, insn = run(module, bytes.fromhex("66480f3a16c801"))
            self.assertEqual((insn.op, insn.width), ("pextrq", 8))
            self.assertEqual(m.regs[0], 0x0F0E0D0C0B0A0908)
            self.assertEqual(m.xmm[1], XMM1)

    def test_memory_forms_store_exact_width(self):
        for module in MODULES:
            # 66 0f 3a 14 08 05 = pextrb [rax], xmm1, 5
            m, insn = run(module, bytes.fromhex("660f3a140805"), mem=True)
            self.assertEqual((insn.op, insn.width), ("pextrb", 1))
            self.assertEqual(m.memory.bytes_at(module.HEAP_BASE, 4),
                             b"\x05\xaa\xaa\xaa")
            # 66 0f 3a 16 08 02 = pextrd [rax], xmm1, 2
            m, insn = run(module, bytes.fromhex("660f3a160802"), mem=True)
            self.assertEqual((insn.op, insn.width), ("pextrd", 4))
            self.assertEqual(m.memory.bytes_at(module.HEAP_BASE, 8),
                             bytes([8, 9, 10, 11]) + b"\xaa" * 4)
            # 66 48 0f 3a 16 08 00 = pextrq [rax], xmm1, 0
            m, insn = run(module, bytes.fromhex("66480f3a160800"), mem=True)
            self.assertEqual((insn.op, insn.width), ("pextrq", 8))
            self.assertEqual(m.memory.bytes_at(module.HEAP_BASE, 16),
                             bytes(range(8)) + b"\xaa" * 8)

    def test_bare_and_rep_prefixes_rejected(self):
        for module in MODULES:
            for code in ("0f3a14c805", "f20f3a14c805", "f30f3a16c801"):
                with self.assertRaises(module.EvidenceError):
                    module.decode(
                        lambda va, n, c=bytes.fromhex(code): c + b"\x90" * 16,
                        0x1000)


if __name__ == "__main__":
    unittest.main()
