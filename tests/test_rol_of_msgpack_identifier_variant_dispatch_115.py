import importlib.util
import sys
import types
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
for name in ('elf_index', 'fde_extents'):
    sys.modules.setdefault(name, types.ModuleType(name))
sys.modules['elf_index'].sections = lambda *a, **k: None
sys.modules['fde_extents'].eh_frame_records = lambda *a, **k: None
sys.modules['fde_extents'].uleb = lambda *a, **k: None

MODULES = ('re010_action_msgpack_identifier_115',
           're010_variant_payload_dispatch_115')


def load(name):
    spec = importlib.util.spec_from_file_location(
        name, ROOT / 'tools' / (name + '.py'))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class RolFlagsTest(unittest.TestCase):
    def test_rol_cf_of_and_count_masking(self):
        for name in MODULES:
            mod = load(name)
            for w in (16, 32, 64):
                mask = (1 << w) - 1
                values = (0, 1, mask, 1 << (w - 1), (1 << (w - 1)) | 1,
                          0x8001 & mask, 0x4000 & mask)
                for v in values:
                    for imm in (0, 1, 2, w - 1, w, 32, 33, 64, 65, 255):
                        for c0, o0 in ((0, 0), (0, 1), (1, 0), (1, 1)):
                          with self.subTest(name=name, w=w, v=hex(v), imm=imm, c0=c0, o0=o0):
                                m = object.__new__(mod.Machine)
                                m.r = [0] * 16
                                upper = 0xABCD0000 if w == 16 else 0
                                m.r[0] = upper | v
                                m.flags = dict(z=1, c=c0, s=1, o=o0)
                                ins = mod.Insn()
                                ins.op, ins.w, ins.a, ins.b = 'rol', w, ('r', 0), imm
                                m.step(ins, 0)
                                cnt = imm & (63 if w == 64 else 31)
                                n = cnt % w
                                r = ((v << n) | (v >> (w - n))) & mask if n else v
                                cf, of = c0, o0
                                if cnt:
                                    cf = r & 1
                                    if cnt == 1:
                                        of = ((r >> (w - 1)) & 1) ^ cf
                                ctx = (name, w, hex(v), imm, c0, o0)
                                self.assertEqual(m.r[0] & mask, r, ctx)
                                if w == 16:
                                    self.assertEqual(m.r[0] >> 16, upper >> 16, ctx)
                                self.assertEqual(m.flags['c'], cf, ctx)
                                self.assertEqual(m.flags['o'], of, ctx)
                                self.assertEqual((m.flags['z'], m.flags['s']), (1, 1), ctx)


if __name__ == '__main__':
    unittest.main()
