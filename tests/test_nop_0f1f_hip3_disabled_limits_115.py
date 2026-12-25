"""0F 1F /0 NOP r/m in the hip3 disabled-state and limits/schema/state
node #115 interpreters: decode length/forms, execute as a true no-op
(no register, flag or memory access), refuse /1-/7."""
import importlib.util
import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tools'))


def load(name):
    spec = importlib.util.spec_from_file_location(name, ROOT / 'tools' / (name + '.py'))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


MODS = [load('hip3_disabled_state_codec_115'), load('hip3_limits_schema_codec_115')]
ENTRY = 0x400000


class FakeImage:
    def __init__(self, code):
        self.code = code
        self.cache = {}

    def read(self, va, n):
        off = va - ENTRY
        chunk = self.code[off:off + n] if off >= 0 else b''
        return chunk + b'\xcc' * (n - len(chunk))


class Nop0f1f(unittest.TestCase):
    def run_code(self, mod, code, regs=None):
        img = FakeImage(code + b'\xc3')
        m = mod.Machine(img, {})
        m.regs[0] = 0x1000_0000  # unset scratch: a memory read would Reject
        m.regs[3] = 0x1122334455667788
        for r, v in (regs or {}).items():
            m.regs[r] = v
        m.zf = m.cf = True
        if hasattr(m, 'sf'):
            m.sf = m.of = True
        before = dict(m.regs)
        m.run(ENTRY)
        return m, before

    def test_forms_are_noops(self):
        forms = [
            bytes.fromhex('0f1f00'),          # nop [rax]
            bytes.fromhex('0f1fc0'),          # nop eax
            bytes.fromhex('660f1f00'),        # nop ax (66h ignored)
            bytes.fromhex('480f1fc0'),        # nop rax (REX.W ignored)
            bytes.fromhex('0f1f440000'),      # nop [rax+rax+0]
            bytes.fromhex('0f1f8000010000'),  # nop [rax+0x100]
            bytes.fromhex('0f1f0500000000'),  # nop [rip+0]
        ]
        for mod in MODS:
            for code in forms:
                with self.subTest(mod=mod.__name__, code=code.hex()):
                    ins = mod.decode(FakeImage(code), ENTRY)
                    self.assertEqual((ins.op, ins.length), ('nop', len(code)))
                    m, before = self.run_code(mod, code)
                    for r in range(16):
                        if r != 4:
                            self.assertEqual(m.regs[r], before[r])
                    self.assertTrue(m.zf and m.cf)
                    if hasattr(m, 'sf'):
                        self.assertTrue(m.sf and m.of)

    def test_reserved_subforms_refused(self):
        for mod in MODS:
            for sub in range(1, 8):
                code = bytes([0x0f, 0x1f, 0xc0 | (sub << 3)])
                with self.subTest(mod=mod.__name__, sub=sub):
                    with self.assertRaises(mod.Reject):
                        mod.decode(FakeImage(code), ENTRY)


if __name__ == '__main__':
    unittest.main()
