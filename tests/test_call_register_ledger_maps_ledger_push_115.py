#!/usr/bin/env python3
"""FF /2 register indirect call (call rax / call r8) in the ledger #115 emulators.

Both decoders accept the register form, but Machine.call fed the
register operand tuple to ea(), which unpacks a 7-field memory
operand, so a decoded `call rax` crashed with a raw ValueError
instead of dispatching to the full 64-bit register contents.
The memory form keeps naming its slot (panic/stub key), unchanged.
"""
import importlib.util
import pathlib
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]


def _load(name):
    spec = importlib.util.spec_from_file_location(
        name, ROOT / 'tools' / (name + '.py'))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


MODULES = (_load('ledger_maps_115'), _load('ledger_push_115'))


def decode(m, hexcode, va=0x1000):
    return m.decode_one(bytes.fromhex(hexcode) + b'\x90' * 16, 0, va)


class CallRegisterTest(unittest.TestCase):
    def test_call_rax_dispatches_to_stub(self):
        for m in MODULES:
            with self.subTest(m.__name__):
                ins = decode(m, 'ffd0')
                self.assertEqual(ins.op, 'call')
                mach = m.Machine(None, [ins])
                mach.regs[0] = 0x2000
                hits = []
                mach.stubs = {0x2000: lambda: hits.append(1)}
                mach.call(ins)
                self.assertEqual(hits, [1])

    def test_call_r8_rex_b_and_unmodelled_target(self):
        for m in MODULES:
            with self.subTest(m.__name__):
                ins = decode(m, '41ffd0')  # call r8
                mach = m.Machine(None, [ins])
                mach.regs[8] = 0x3000
                hits = []
                mach.stubs = {0x3000: lambda: hits.append(1)}
                mach.call(ins)
                self.assertEqual(hits, [1])
                mach.regs[8] = 0x4000
                with self.assertRaises(m.Unmodelled):
                    mach.call(ins)

    def test_memory_slot_form_unchanged_and_opsize16_refused(self):
        for m in MODULES:
            with self.subTest(m.__name__):
                ins = decode(m, 'ff142500200000')  # call qword ptr [0x2000]
                mach = m.Machine(None, [ins])
                hits = []
                mach.stubs = {0x2000: lambda: hits.append(1)}
                mach.call(ins)
                self.assertEqual(hits, [1])
                with self.assertRaises(m.EvidenceError):
                    decode(m, '66ffd0')


if __name__ == '__main__':
    unittest.main()
