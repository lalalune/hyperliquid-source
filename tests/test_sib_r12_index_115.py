#!/usr/bin/env python3
"""SIB index=100 with REX.X is r12, not no-index (#115).

bridge_state_serializer's extra-form decoder accepted a SIB byte only
when the index field was 100 and then dropped the index entirely, so
42 6b 04 63 03 (imul eax, [rbx+r12*2], 3) addressed [rbx] instead of
[rbx+r12*2].  action_wire_typed_data computed the extended index (12)
but refused it as an unsupported SIB index, so 4a 8b 04 63
(mov rax, [rbx+r12*2]) would not decode at all.  Per Intel SDM, SIB
index=100 means no index only without REX.X; with REX.X it is r12 at
the SIB scale.  The unextended no-index controls must stay [rbx]
(the scale bits are ignored when there is no index).
"""
import pathlib
import sys
import types
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "tools"))
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
sys.modules.setdefault("elf_index", types.SimpleNamespace(sections=lambda data: []))
sys.modules.setdefault(
    "fde_extents", types.SimpleNamespace(fde_extents=lambda data: (None, [])))
import action_wire_typed_data_115 as wire  # noqa: E402
import bridge_state_serializer_115 as bridge  # noqa: E402

CODE, DATA = 0x10000, 0x50000


class Image:
    def __init__(self, code):
        self.code = code + b"\x00" * 16
        self.cache = {}
        self.got = []

    def read(self, va, n):
        return self.code[va - CODE:va - CODE + n]


def bridge_ea(code):
    ins = bridge.extra_decode(Image(code), CODE)
    machine = bridge.Machine(Image(code), {})
    machine.regs[3], machine.regs[12] = DATA, 0x10
    return machine.ea(ins.rm), ins.length


def run_wire(code):
    emu = wire.Machine(Image(code), 0)
    emu.regs[3], emu.regs[12] = DATA, 0x10
    emu.write(DATA, 8, 0x1111)
    emu.write(DATA + 0x20, 8, 0x2222)
    nxt = emu.step(CODE)
    return emu.regs[0], nxt - CODE


class SibR12Index(unittest.TestCase):
    def test_bridge_extra_rex_x_index100_is_r12(self):
        # 42 6b 04 63 03: imul eax, [rbx + r12*2], 3
        self.assertEqual(
            bridge_ea(bytes([0x42, 0x6B, 0x04, 0x63, 0x03])), (DATA + 0x20, 5))

    def test_bridge_extra_no_index_control(self):
        # 6b 04 63 03: imul eax, [rbx], 3 (scale bits ignored, no index)
        self.assertEqual(
            bridge_ea(bytes([0x6B, 0x04, 0x63, 0x03])), (DATA, 4))

    def test_wire_rex_x_index100_is_r12(self):
        # 4a 8b 04 63: mov rax, [rbx + r12*2]
        self.assertEqual(run_wire(bytes([0x4A, 0x8B, 0x04, 0x63])), (0x2222, 4))

    def test_wire_no_index_control(self):
        # 48 8b 04 63: mov rax, [rbx] (scale bits ignored, no index)
        self.assertEqual(run_wire(bytes([0x48, 0x8B, 0x04, 0x63])), (0x1111, 4))


if __name__ == "__main__":
    unittest.main()
