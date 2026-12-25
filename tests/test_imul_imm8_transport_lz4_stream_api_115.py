"""Regression: 6b imul r, r/m, imm8 must decode and execute.

transport_lz4_stream_api_115 decoded only the 69 imm16/32 form;
the equally standard 6b imm8 form raised Fault('unsupported
opcode 6b'). Sibling tools (ledger_maps_115, ledger_push_115,
open_order_threshold_115, fees_credit_distribution_115) decode
both forms.
"""
import importlib.util
import sys
import types
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tools'))
# The tool imports elf_index at module level; stub it so the
# decoder/evaluator can be exercised without the node image.
sys.modules.setdefault('elf_index', types.SimpleNamespace(sections=lambda d: []))

_spec = importlib.util.spec_from_file_location(
    'transport_lz4_stream_api_115',
    ROOT / 'tools' / 'transport_lz4_stream_api_115.py')
mod = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(mod)

VA = 0x1000


def decode_bytes(raw):
    img = mod.Image.__new__(mod.Image)
    img.data = b''
    img.secs = []
    img.patches = {VA + i: b for i, b in enumerate(raw)}
    img.cache = {}
    return mod.decode(img, VA)


def run(raw, regs):
    ins = decode_bytes(raw)
    machine = mod.Machine.__new__(mod.Machine)
    machine.regs = [0] * 16
    for reg, value in regs.items():
        machine.regs[reg] = value
    machine.flags = {'zf': 0, 'sf': 0, 'cf': 0, 'of': 0, 'pf': 0}
    machine.writes = {}
    machine.fills = []
    machine.trace = []
    machine.seed = 1
    nxt = machine.step(ins)
    return ins, machine, nxt


class ImulImm8Test(unittest.TestCase):
    def test_32bit_negative_imm8(self):
        # 6b c0 fb = imul eax, eax, -5
        ins, machine, nxt = run(bytes([0x6b, 0xc0, 0xfb]), {0: 7})
        self.assertEqual(ins.op, 'imul3')
        self.assertEqual(ins.bits, 32)
        self.assertEqual(ins.imm, -5)
        self.assertEqual(ins.size, 3)
        self.assertEqual(nxt, VA + 3)
        self.assertEqual(machine.regs[0], (-35) & 0xffffffff)
        self.assertEqual(machine.flags['cf'], 0)
        self.assertEqual(machine.flags['of'], 0)

    def test_64bit_imm8_sign_extended(self):
        # 48 6b c8 80 = imul rcx, rax, -128
        ins, machine, _ = run(bytes([0x48, 0x6b, 0xc8, 0x80]), {0: 3})
        self.assertEqual(ins.bits, 64)
        self.assertEqual(ins.imm, -128)
        self.assertEqual(machine.regs[1], (-384) & ((1 << 64) - 1))

    def test_16bit_imm8(self):
        # 66 6b d8 7f = imul bx, ax, 127
        ins, machine, _ = run(bytes([0x66, 0x6b, 0xd8, 0x7f]), {0: 2})
        self.assertEqual(ins.bits, 16)
        self.assertEqual(ins.imm, 127)
        self.assertEqual(machine.regs[3] & 0xffff, 254)

    def test_overflow_sets_cf_of(self):
        # 6b c0 7f = imul eax, eax, 127 with eax = 0x02000000
        _, machine, _ = run(bytes([0x6b, 0xc0, 0x7f]), {0: 0x02000000})
        self.assertEqual(machine.flags['cf'], 1)
        self.assertEqual(machine.flags['of'], 1)

    def test_imm32_form_still_decodes(self):
        # 69 c0 fb ff ff ff = imul eax, eax, -5 (existing form)
        ins, machine, _ = run(
            bytes([0x69, 0xc0, 0xfb, 0xff, 0xff, 0xff]), {0: 7})
        self.assertEqual(ins.imm, -5)
        self.assertEqual(machine.regs[0], (-35) & 0xffffffff)


if __name__ == '__main__':
    unittest.main()
