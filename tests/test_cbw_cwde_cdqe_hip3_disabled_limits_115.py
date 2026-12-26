#!/usr/bin/env python3
"""CBW/CWDE/CDQE (0x98) in two HIP-3 #115 interpreters.

Both tools sign-extended through MOVSX/MOVSXD but had no arm for the
accumulator form 0x98, so `66 98` (cbw), `98` (cwde) and `48 98`
(cdqe) all raised "unsupported opcode 0x98".  The operand size picks
the form: 66h sign-extends AL into AX (upper bits preserved), the
bare form sign-extends AX into EAX (zero-extended into RAX), and
REX.W sign-extends EAX into RAX, winning over a 66h prefix.  Flags
are not affected.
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


MODULES = [load("hip3_disabled_state_codec_115"),
           load("hip3_limits_schema_codec_115")]
VA = 0x1000


class Image:
    def __init__(self, code):
        self.code = code.ljust(16, b"\x90")
        self.cache = {}

    def read(self, va, n):
        return self.code[va - VA:va - VA + n]


def run(module, hexbytes, rax):
    image = Image(bytes.fromhex(hexbytes) + b"\xc3")
    machine = module.Machine(image, {})
    machine.regs[0] = rax
    machine.zf = machine.cf = True
    machine.run(VA)
    return machine


class CbwCwdeCdqe(unittest.TestCase):
    def test_cbw_66(self):
        for module in MODULES:
            with self.subTest(module=module.__name__):
                # AL=0x80 -> AX=0xff80, upper bits preserved.
                m = run(module, "6698", 0x1122334455667780)
                self.assertEqual(m.regs[0], 0x112233445566FF80)
                # AL=0x7f -> AX=0x007f.
                m = run(module, "6698", 0x112233445566777F)
                self.assertEqual(m.regs[0], 0x112233445566007F)
                self.assertTrue(m.zf and m.cf)

    def test_cwde_bare(self):
        for module in MODULES:
            with self.subTest(module=module.__name__):
                # AX=0x8000 -> EAX=0xffff8000, zero-extended.
                m = run(module, "98", 0x11223344FFFF8000)
                self.assertEqual(m.regs[0], 0x00000000FFFF8000)
                # AX=0x7fff -> EAX=0x00007fff (EAX high half dropped).
                m = run(module, "98", 0x1122334480007FFF)
                self.assertEqual(m.regs[0], 0x0000000000007FFF)
                self.assertTrue(m.zf and m.cf)

    def test_cdqe_rexw(self):
        for module in MODULES:
            with self.subTest(module=module.__name__):
                m = run(module, "4898", 0x1122334480000000)
                self.assertEqual(m.regs[0], 0xFFFFFFFF80000000)
                m = run(module, "4898", 0x112233447FFFFFFF)
                self.assertEqual(m.regs[0], 0x000000007FFFFFFF)
                # REX.W wins over 66h: still EAX -> RAX.
                m = run(module, "664898", 0x112233447FFFFFFF)
                self.assertEqual(m.regs[0], 0x000000007FFFFFFF)
                self.assertTrue(m.zf and m.cf)

    def test_prefixed_forms_rejected(self):
        for module in MODULES:
            with self.subTest(module=module.__name__):
                for bad in ("f398", "f298"):
                    with self.assertRaises(module.Reject):
                        run(module, bad, 0x80)


if __name__ == "__main__":
    unittest.main()
