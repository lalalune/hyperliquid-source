import importlib.util
import pathlib
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]


def load(name):
    spec = importlib.util.spec_from_file_location(name, ROOT / 'tools' / f'{name}.py')
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


TOOLS = [load('ledger_maps_115'), load('ledger_push_115')]


def run(mod, hexcode, regs=None, mem=None):
    code = bytes.fromhex(hexcode) + b'\xc3'
    insns, i = [], 0
    while i < len(code):
        ins = mod.decode_one(code, i, 0x1000 + i)
        insns.append(ins)
        i += ins.size
    mach = mod.Machine(None, insns)
    mach.regs[4] = 0x8000
    for idx, val in (regs or {}).items():
        mach.regs[idx] = val
    arena = None
    if mem is not None:
        arena = mach.arena(64, strict=False)
        mach.regs[3] = arena.base
        mach.store(arena.base, 8, mem)
    mach.run(0x1000)
    return mach, arena


class XaddTest(unittest.TestCase):
    def test_widths_and_flags(self):
        for mod in TOOLS:
            # xadd ecx, eax: 0xffffffff + 2 wraps, CF set, ecx gets old eax.
            m, _ = run(mod, '0fc1c8', {0: 0xdeadbeef_ffffffff, 1: 2})
            self.assertEqual(m.regs[0], 1)
            self.assertEqual(m.regs[1], 0xffffffff)
            self.assertTrue(m.cf)
            self.assertFalse(m.zf or m.of)
            # xadd rcx, rax: signed overflow, OF+SF set, no CF.
            m, _ = run(mod, '480fc1c8', {0: 0x7fffffffffffffff, 1: 1})
            self.assertEqual(m.regs[0], 0x8000000000000000)
            self.assertEqual(m.regs[1], 0x7fffffffffffffff)
            self.assertTrue(m.of and m.sf)
            self.assertFalse(m.cf or m.zf)
            # xadd cl, al: byte sum, upper bits of both registers kept.
            m, _ = run(mod, '0fc0c8', {0: 0x11223344556677c8, 1: 0x99aabbccddeeff64})
            self.assertEqual(m.regs[0], 0x112233445566772c)
            self.assertEqual(m.regs[1], 0x99aabbccddeeffc8)
            self.assertTrue(m.cf)
            # xadd cx, ax: 16-bit zero result sets ZF/PF, upper bits kept.
            m, _ = run(mod, '660fc1c8', {0: 0x12345678ffff, 1: 0x9abcdef00001})
            self.assertEqual(m.regs[0], 0x123456780000)
            self.assertEqual(m.regs[1], 0x9abcdef0ffff)
            self.assertTrue(m.cf and m.zf and m.pf)

    def test_memory_rex_and_same_register(self):
        for mod in TOOLS:
            # xadd [rbx], ecx: memory gets sum, ecx gets old memory value.
            m, arena = run(mod, '0fc10b', {1: 5}, mem=37)
            self.assertEqual(m.load(arena.base, 4), 42)
            self.assertEqual(m.regs[1], 37)
            # xadd r8d, eax (REX.R source) and xadd eax, r8d (REX.B dest).
            m, _ = run(mod, '440fc1c0', {0: 10, 8: 3})
            self.assertEqual((m.regs[0], m.regs[8]), (13, 10))
            m, _ = run(mod, '410fc1c0', {0: 10, 8: 3})
            self.assertEqual((m.regs[8], m.regs[0]), (13, 3))
            # xadd eax, eax doubles.
            m, _ = run(mod, '0fc1c0', {0: 21})
            self.assertEqual(m.regs[0], 42)

    def test_high_byte_guard(self):
        for mod in TOOLS:
            with self.assertRaises(mod.EvidenceError):
                mod.decode_one(bytes.fromhex('0fc0e0'), 0, 0x1000)  # xadd ah, al
            with self.assertRaises(mod.EvidenceError):
                mod.decode_one(bytes.fromhex('0fc0c4'), 0, 0x1000)  # xadd al, ah


if __name__ == '__main__':
    unittest.main()
