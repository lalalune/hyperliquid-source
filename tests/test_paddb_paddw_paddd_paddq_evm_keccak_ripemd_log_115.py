import pathlib
import sys
import types
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
for _name in ("elf_index", "fde_extents"):
    if _name not in sys.modules:
        _stub = types.ModuleType(_name)
        _stub.sections = lambda blob: []
        _stub.eh_frame_records = lambda blob, secs: (None, [])
        sys.modules[_name] = _stub

import evm_keccak_ripemd_115 as keccak  # noqa: E402
import evm_log_opcodes_115 as log  # noqa: E402

FORMS = {"paddb": (0xFC, 8), "paddw": (0xFD, 16), "paddd": (0xFE, 32), "paddq": (0xD4, 64)}


def lanes(a, b, width):
    lane = (1 << width) - 1
    return sum((((a >> (width * i)) & lane) + ((b >> (width * i)) & lane) & lane) << (width * i)
               for i in range(128 // width))


def run_keccak(code, xmm0, xmm1, mem=None):
    row = keccak.decode(lambda va, n: code + bytes(16), 0x1000)
    m = keccak.Machine.__new__(keccak.Machine)
    m.xmm = [0] * 16
    m.xmm[0], m.xmm[1] = xmm0, xmm1
    m.regs = [0] * 16
    m.memory = types.SimpleNamespace(bytes_at=lambda at, n: (mem or 0).to_bytes(16, "little"))
    m.step(row)
    return m


def run_log(code, xmm0, xmm1, mem=None):
    m = log.Machine.__new__(log.Machine)
    m.image = types.SimpleNamespace(code=lambda va, n: code + bytes(16),
                                    section_of=lambda at: (None, None))
    m.override, m.cache, m.words, m.writes, m.stubs = {}, {}, {}, set(), {}
    m.regions = []
    m.regs = [0] * 16
    m.xmm = [0] * 16
    m.xmm[0], m.xmm[1] = xmm0, xmm1
    m.zf = m.sf = m.cf = m.pf = True
    if mem is not None:
        m.add_region(0x2000, 16, mem.to_bytes(16, "little"))
        m.regs[0] = 0x2000
    m.step(0x1000)
    return m


class PaddTests(unittest.TestCase):
    """PADDB/PADDW/PADDD/PADDQ (66 0F FC/FD/FE/D4) in both EVM evaluators.

    Both tools model the neighbouring packed forms (PCMPEQB 66 0F 74 in
    evm_keccak_ripemd, PSUBW/PSUBD/PSUBQ 66 0F F9/FA/FB in
    evm_log_opcodes) but every PADDB/W/D/Q form was refused as
    undecodable/unsupported.  Each lane adds modulo its width; the
    unprefixed MMX forms stay refused.
    """

    def test_wrapping_lane_adds(self):
        a = 0xFF01_7FFF_FFFFFFFF_8000_0001_00FF_1234_5678
        b = 0x0202_0001_00000001_8000_FFFF_FF01_EDCB_A988
        for name, (opcode, width) in FORMS.items():
            code = bytes([0x66, 0x0F, opcode, 0xC1])  # padd* xmm0, xmm1
            with self.subTest(form=name, tool="keccak"):
                self.assertEqual(run_keccak(code, a, b).xmm[0], lanes(a, b, width))
            with self.subTest(form=name, tool="log"):
                self.assertEqual(run_log(code, a, b).xmm[0], lanes(a, b, width))

    def test_memory_operand(self):
        a, mem = (1 << 128) - 1, 0x01010101010101010101010101010101
        code = bytes([0x66, 0x0F, 0xFC, 0x00])  # paddb xmm0, [rax]
        self.assertEqual(run_keccak(code, a, 0, mem).xmm[0], 0)
        self.assertEqual(run_log(code, a, 0, mem).xmm[0], 0)

    def test_high_registers_and_flags_untouched(self):
        # 66 41 0f fe c8 = paddd xmm1, xmm8 (REX.B)
        code = bytes([0x66, 0x41, 0x0F, 0xFE, 0xC8])
        m = run_log(code, 0, 5)
        m.xmm[8] = 7
        m.cache.clear()
        m.step(0x1000)
        self.assertEqual(m.xmm[1], 12)
        self.assertTrue(m.zf and m.sf and m.cf and m.pf)

    def test_unprefixed_mmx_forms_refused(self):
        for opcode, _ in FORMS.values():
            code = bytes([0x0F, opcode, 0xC1])
            with self.subTest(opcode=hex(opcode)):
                with self.assertRaises(Exception):
                    run_keccak(code, 0, 0)
                with self.assertRaises(Exception):
                    run_log(code, 0, 0)

    def test_sibling_forms_still_work(self):
        a, b = 0x00FF00FF00FF00FF00FF00FF00FF00FF, 0x0F0F0F0F0F0F0F0F0F0F0F0F0F0F0F0F
        m = run_keccak(bytes([0x66, 0x0F, 0x74, 0xC1]), a, b)  # pcmpeqb
        self.assertEqual(m.xmm[0], 0)
        m = run_log(bytes([0x66, 0x0F, 0xFA, 0xC1]), 10, 3)  # psubd
        self.assertEqual(m.xmm[0], 7)


if __name__ == "__main__":
    unittest.main()
