import pathlib
import struct
import sys
import types
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import bole_index_writer_115  # noqa: E402
import node115_consensus_timeout_flow  # noqa: E402
import oi_cap_predicate_115  # noqa: E402
import oi_price_gate_115  # noqa: E402
import prune_user_states_115  # noqa: E402
import x86_115  # noqa: E402

SHARED = x86_115
CVTT_ONLY = (
    oi_cap_predicate_115,
    oi_price_gate_115,
    prune_user_states_115,
    bole_index_writer_115,
    node115_consensus_timeout_flow,
)
MODULES = (SHARED,) + CVTT_ONLY


def bits(value):
    return struct.unpack("<Q", struct.pack("<d", value))[0]


def window(raw):
    data = bytes(raw) + bytes(16)
    return lambda va, count: data[va:va + count]


class CvtWidthTests(unittest.TestCase):
    def machine(self, module):
        machine = module.Machine.__new__(module.Machine)
        machine.regs = [0] * 16
        machine.xmm = [0] * 16
        machine.cf = machine.of = None
        if hasattr(module.Machine, "step"):
            machine.intercepts = {}
        return machine

    def row(self, op, width, a, b):
        return types.SimpleNamespace(op=op, width=width, a=a, b=b, target=0, next=0, va=0, cc=0)

    def test_shared_decode_uses_rex_w_for_cvt_width(self):
        cases = (
            ([0xF2, 0x0F, 0x2A, 0xC1], "cvtsi2sd", 4),
            ([0xF2, 0x48, 0x0F, 0x2A, 0xC1], "cvtsi2sd", 8),
            ([0xF2, 0x0F, 0x2C, 0xC1], "cvttsd2si", 4),
            ([0xF2, 0x48, 0x0F, 0x2C, 0xC1], "cvttsd2si", 8),
            ([0xF2, 0x0F, 0x2A, 0x84, 0x24, 0x80, 0x00, 0x00, 0x00], "cvtsi2sd", 4),
        )
        for raw, op, width in cases:
            insn = SHARED.decode(window(raw), 0)
            self.assertEqual((insn.op, insn.width), (op, width), raw)

    def test_cvttsd2si_decode_width_on_remaining_copies(self):
        for module in MODULES:
            narrow = module.decode(window([0xF2, 0x0F, 0x2C, 0xC1]), 0)
            wide = module.decode(window([0xF2, 0x48, 0x0F, 0x2C, 0xC1]), 0)
            self.assertEqual((narrow.op, narrow.width), ("cvttsd2si", 4), module.__name__)
            self.assertEqual((wide.op, wide.width), ("cvttsd2si", 8), module.__name__)

    def test_cvtsi2sd_32bit_ignores_high_bits(self):
        machine = self.machine(SHARED)
        machine.regs[1] = 0xDEADBEEF_FFFFFFFE
        machine.step(self.row("cvtsi2sd", 4, ("x", 0), ("r", 1)))
        self.assertEqual(machine.xmm[0] & (1 << 64) - 1, bits(-2.0))
        machine = self.machine(SHARED)
        machine.regs[1] = (1 << 64) - 2
        machine.step(self.row("cvtsi2sd", 8, ("x", 0), ("r", 1)))
        self.assertEqual(machine.xmm[0] & (1 << 64) - 1, bits(-2.0))

    def test_cvttsd2si_32bit_range_and_zero_extend(self):
        for module in MODULES:
            machine = self.machine(module)
            machine.xmm[1] = bits(3e9)
            machine.regs[0] = (1 << 64) - 1
            machine.step(self.row("cvttsd2si", 4, ("r", 0), ("x", 1)))
            self.assertEqual(machine.regs[0], 0x80000000, module.__name__)
            machine = self.machine(module)
            machine.xmm[1] = bits(-3.7)
            machine.regs[0] = (1 << 64) - 1
            machine.step(self.row("cvttsd2si", 4, ("r", 0), ("x", 1)))
            self.assertEqual(machine.regs[0], 0xFFFFFFFD, module.__name__)
            machine = self.machine(module)
            machine.xmm[1] = bits(3e9)
            machine.step(self.row("cvttsd2si", 8, ("r", 0), ("x", 1)))
            self.assertEqual(machine.regs[0], 3000000000, module.__name__)

    def test_shared_real_bole_site_converts_dword(self):
        image = SHARED.load_image()
        va = 0x38E687B
        row = SHARED.decode(lambda addr, count: image.blob[image.offset(addr):image.offset(addr) + count], va)
        self.assertEqual((row.op, row.width, row.size), ("cvtsi2sd", 4, 9))
        machine = SHARED.Machine(image)
        machine.regs[SHARED.RSP] = SHARED.STACK_TOP - 0x200
        machine.memory.write(machine.regs[SHARED.RSP] + 0x80, 4, 0xFFFFFFFE)
        machine.step(row)
        self.assertEqual(machine.xmm[0] & (1 << 64) - 1, bits(-2.0))


if __name__ == "__main__":
    unittest.main()
