"""SAR/ROR group-2 forms (C1 imm8, D1 by one, D3 by CL) in the dex-registry
node #115 interpreters: both decoders rejected /1 and /7 and the D1/D3
spellings outright, although signed division rounding and rotate-right are
ordinary compiler output."""
import sys
import types
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tools'))


class Reject(Exception):
    pass


def _sx(v, bits):
    return v - (1 << bits) if v >> (bits - 1) & 1 else v


# Stub the shared capture reader / ELF parsers: the interpreters only need
# these names at import time, and the fake image below replaces the capture.
_eng = types.ModuleType('hip3_subrecord_helpers_115')
_eng.TARGET = ROOT / 'unused'
_eng.SHA115 = '0' * 64
_eng.Reject = Reject
_eng.Image = object
_eng.sx = _sx
sys.modules.setdefault('hip3_subrecord_helpers_115', _eng)
for _name in ('elf_index', 'fde_extents'):
    sys.modules.setdefault(_name, types.ModuleType(_name))

import dex_registry_container_writers_115 as container  # noqa: E402
import dex_registry_entry_stages_115 as stages  # noqa: E402

MODULES = (container, stages)
VA = 0x1000


class FakeImage:
    def __init__(self, code):
        self.code = bytes(code)
        self.cache = {}
        self.reloc = {}

    def read(self, va, n):
        off = va - VA
        chunk = self.code[off:off + n] if off >= 0 else b''
        return chunk + b'\x90' * (n - len(chunk))


def run(mod, code, preset=None):
    machine = mod.Machine(FakeImage(code), set(), {}, {}, set())
    for flag, value in (preset or {}).items():
        setattr(machine, flag, value)
    machine.run(VA)
    return machine


class SarRorTest(unittest.TestCase):
    def test_decode_forms(self):
        for mod in MODULES:
            cases = [
                (bytes.fromhex('c1f803'), 'sar', 4, ('i', 3)),
                (bytes.fromhex('c1c801'), 'ror', 4, ('i', 1)),
                (bytes.fromhex('d1f8'), 'sar', 4, ('i', 1)),
                (bytes.fromhex('d3c8'), 'ror', 4, ('r', 1)),
                (bytes.fromhex('48c1f83f'), 'sar', 8, ('i', 63)),
                (bytes.fromhex('66c1f802'), 'sar', 2, ('i', 2)),
            ]
            for code, mn, size, b in cases:
                ins = mod.decode(FakeImage(code), VA)
                self.assertEqual((ins.mn, ins.size, ins.b, ins.length),
                                 (mn, size, b, len(code)), (mod.__name__, code.hex()))

    def test_rejects_unmodelled_group2(self):
        for mod in MODULES:
            # /2 rcl, /3 rcr, /6 sal alias and the C0 byte form stay refused.
            for code in ('c1d001', 'c1d801', 'c1f001', 'd1d0', 'c0f802'):
                with self.assertRaises(Reject, msg=(mod.__name__, code)):
                    mod.decode(FakeImage(bytes.fromhex(code)), VA)

    def test_sar_sign_extends_and_flags(self):
        # mov eax, -16; sar eax, 2; ret  ->  -4, CF=bit1 of -16 = 0, OF
        # undefined for count != 1, SF set, ZF clear.
        code = bytes.fromhex('b8f0ffffff' 'c1f802' 'c3')
        for mod in MODULES:
            m = run(mod, code)
            self.assertEqual(m.regs[0], 0xFFFFFFFC, mod.__name__)
            self.assertEqual((m.cf, m.of, m.sf, m.zf), (False, None, True, False))

    def test_sar_by_cl_masks_count(self):
        # mov eax, -16; mov ecx, 33; sar eax, cl; ret -> a 32-bit SAR
        # masks the count to 5 bits (6 bits only for a 64-bit operand),
        # so 33 & 31 = 1: result -8, CF = bit0 of -16 = 0, OF clear for
        # count 1.  (An unmasked/6-bit count of 33 would saturate to -1.)
        code = bytes.fromhex('b8f0ffffff' 'b921000000' 'd3f8' 'c3')
        for mod in MODULES:
            m = run(mod, code)
            self.assertEqual(m.regs[0], 0xFFFFFFF8, mod.__name__)
            self.assertEqual((m.cf, m.of), (False, False))

    def test_sar_by_one_64bit(self):
        # mov rax, -8; sar rax, 1; ret -> -4, CF=0, OF=0 for count 1.
        code = bytes.fromhex('48b8f8ffffffffffffff' '48c1f801' 'c3')
        for mod in MODULES:
            m = run(mod, code)
            self.assertEqual(m.regs[0], (1 << 64) - 4, mod.__name__)
            self.assertEqual((m.cf, m.of), (False, False))

    def test_ror_wraps_and_preserves_status_flags(self):
        # mov eax, 0x80000001; ror eax, 1; ret -> 0xc0000000, CF=MSB=1,
        # OF=MSB^next bit=0; SF/ZF/PF are unaffected by rotates.
        code = bytes.fromhex('b801000080' 'c1c801' 'c3')
        for mod in MODULES:
            m = run(mod, code, preset=dict(zf=True, sf=False, pf=True))
            self.assertEqual(m.regs[0], 0xC0000000, mod.__name__)
            self.assertEqual((m.cf, m.of, m.zf, m.sf, m.pf),
                             (True, False, True, False, True))

    def test_zero_masked_count_changes_nothing(self):
        # ror eax, 32 masks to 0 at operand size 4; sar eax, 0 likewise:
        # value and flags are both untouched.
        for tail in ('c1c820', 'c1f800'):
            code = bytes.fromhex('b878563412' + tail + 'c3')
            for mod in MODULES:
                m = run(mod, code, preset=dict(cf=False, of=False, zf=True))
                self.assertEqual(m.regs[0], 0x12345678, (mod.__name__, tail))
                self.assertEqual((m.cf, m.of, m.zf), (False, False, True))


if __name__ == '__main__':
    unittest.main()
