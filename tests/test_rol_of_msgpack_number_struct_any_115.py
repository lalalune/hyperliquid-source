"""rol flag semantics for the msgpack number-identifier / struct-any tools (#115).

x86-64 masks the rotate count first (5 bits, 6 bits for 64-bit operands).
A masked count of 0 leaves every flag unchanged; a count of 1 defines
OF = MSB(result) XOR CF; CF is the last bit rotated out. ZF/SF are never
touched by rol. Both Machine.step rol handlers used to overwrite CF
unconditionally (even for masked count 0) and never set OF, while
Machine.cond consumes OF (JO/JNO and the signed conditions).
"""
import importlib.util
import sys
import types
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

for _name, _attrs in (('elf_index', ('sections',)),
                      ('fde_extents', ('eh_frame_records', 'uleb'))):
    _stub = types.ModuleType(_name)
    for _attr in _attrs:
        setattr(_stub, _attr, lambda *a, **k: None)
    sys.modules.setdefault(_name, _stub)


def load(name):
    spec = importlib.util.spec_from_file_location(name, ROOT / 'tools' / (name + '.py'))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


MODULES = [load('re010_action_msgpack_number_identifier_115'),
           load('re010_action_msgpack_struct_any_115')]


def expected(w, v, imm, c_in, o_in):
    mask = (1 << w) - 1
    v &= mask
    cnt = imm & (63 if w == 64 else 31)
    n = cnt % w
    r = ((v << n) | (v >> (w - n))) & mask if n else v
    c, o = c_in, o_in
    if cnt:
        c = r & 1
        if cnt == 1:
            o = (r >> (w - 1) & 1) ^ c
    return r, c, o


class RolFlags(unittest.TestCase):
    def test_rol_flags(self):
        for mod in MODULES:
            for w in (16, 32, 64):
                mask = (1 << w) - 1
                values = [0, 1, 2, mask, mask - 1, 1 << (w - 1),
                          (1 << (w - 1)) | 1, 0x5555_5555_5555_5555 & mask,
                          0xAAAA_AAAA_AAAA_AAAA & mask]
                for v in values:
                    for imm in (0, 1, 2, w - 1, w, 32, 33, 64, 65, 255):
                        for c_in in (0, 1):
                            for o_in in (0, 1):
                                m = mod.Machine.__new__(mod.Machine)
                                m.r = [0] * 16
                                m.r[0] = v
                                m.flags = dict(z=1, c=c_in, s=1, o=o_in)
                                ins = mod.Insn()
                                ins.op, ins.a, ins.b, ins.w = 'rol', ('r', 0), imm, w
                                m.step(ins, 0)
                                r, c, o = expected(w, v, imm, c_in, o_in)
                                got = (m.r[0] & mask, m.flags['c'], m.flags['o'],
                                       m.flags['z'], m.flags['s'])
                                with self.subTest(mod=mod.__name__, w=w, v=hex(v),
                                                  imm=imm, c_in=c_in, o_in=o_in):
                                    self.assertEqual(got, (r, c, o, 1, 1))


if __name__ == '__main__':
    unittest.main()
