import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import action_prior_key_wrapper_115 as prior  # noqa: E402
import action_wire_typed_data_115 as typed  # noqa: E402

BASE = 0x1000


class _FakeCode:
    def __init__(self, code):
        self.code = bytes(code) + b"\x90" * 16

    def byte_at(self, va):
        return self.code[va - BASE]


def run_prior(code, rax=0, xmm0=0):
    machine = prior.Machine(_FakeCode(code), {})
    machine.rip = BASE
    machine.r[0] = rax
    machine.x[0] = xmm0
    machine.step()
    return machine


class _FakeImage:
    got = []

    def __init__(self, code):
        self.window = bytes(code) + b"\x90" * 16

    def read(self, va, n):
        if BASE <= va < BASE + len(self.window):
            return self.window[va - BASE:va - BASE + n]
        return b"\x00" * n


def run_typed(code, rax):
    machine = typed.Machine(_FakeImage(code), seed=1)
    machine.regs[0] = rax
    machine.xmm[0] = 0x1234
    return machine, machine.step(BASE)


class CbwCwdeTests(unittest.TestCase):
    def test_cbw_sign_extends_al_into_ax_only(self):
        # 66 98 = cbw: ax = sign-extended al, upper rax bits preserved.
        machine = run_prior(b"\x66\x98", rax=0x123456789ABCDEF0)
        self.assertEqual(machine.r[0], 0x123456789ABCFFF0)
        machine = run_prior(b"\x66\x98", rax=0x123456789ABCDE7F)
        self.assertEqual(machine.r[0], 0x123456789ABC007F)

    def test_cwde_sign_extends_ax_into_eax_and_zeroes_upper(self):
        # 98 = cwde: eax = sign-extended ax, upper rax bits zeroed.
        machine = run_prior(b"\x98", rax=0x123456789ABC8000)
        self.assertEqual(machine.r[0], 0xFFFF8000)
        machine = run_prior(b"\x98", rax=0x123456789ABC7FFF)
        self.assertEqual(machine.r[0], 0x00007FFF)

    def test_cdqe_still_sign_extends_eax(self):
        machine = run_prior(b"\x48\x98", rax=0x1234567880000000)
        self.assertEqual(machine.r[0], 0xFFFFFFFF80000000)


class PmovmskbTests(unittest.TestCase):
    def test_pmovmskb_register_source_decodes(self):
        machine = run_prior(b"\x66\x0f\xd7\xc0", xmm0=(1 << 128) - 1)
        self.assertEqual(machine.r[0], 0xFFFF)

    def test_pmovmskb_memory_source_is_rejected(self):
        # 66 0F D7 is pmovmskb r32, xmm: a memory source is #UD, and the
        # ModRM base register must not be read as an xmm index.
        for code in (b"\x66\x0f\xd7\x00", b"\x66\x0f\xd7\x43\x08",
                     b"\x66\x0f\xd7\x04\x25\x00\x10\x00\x00"):
            with self.assertRaises(prior.Fail, msg=code.hex()):
                run_prior(code, xmm0=(1 << 128) - 1)


class MovapsAlignmentTests(unittest.TestCase):
    def test_movaps_aligned_memory_decodes(self):
        machine, nxt = run_typed(b"\x0f\x28\x00", rax=0x10000)  # movaps xmm0, [rax]
        self.assertEqual((machine.xmm[0], nxt), (0, BASE + 3))
        machine, nxt = run_typed(b"\x0f\x29\x00", rax=0x10000)  # movaps [rax], xmm0
        self.assertEqual(nxt, BASE + 3)

    def test_movaps_unaligned_memory_is_rejected(self):
        for code in (b"\x0f\x28\x00", b"\x0f\x29\x00"):
            with self.assertRaises(typed.Unsupported, msg=code.hex()):
                run_typed(code, rax=0x10001)

    def test_movups_unaligned_memory_still_decodes(self):
        for code in (b"\x0f\x10\x00", b"\x0f\x11\x00"):
            machine, nxt = run_typed(code, rax=0x10001)
            self.assertEqual(nxt, BASE + 3)


if __name__ == "__main__":
    unittest.main()
