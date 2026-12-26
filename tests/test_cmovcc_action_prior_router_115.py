import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))
import action_prior_key_wrapper_115 as prior  # noqa: E402
import action_router_115 as router  # noqa: E402

DEST = 0xAAAAAAAA11111111
SRC = 0xBBBBBBBB22222222

# cc -> (flags that take the move, flags that do not)
CASES = {
    0x0: (dict(o=1), dict(o=0)),                    # CMOVO / CMOVNO
    0x1: (dict(o=0), dict(o=1)),
    0x2: (dict(c=1), dict(c=0)),                    # CMOVB / CMOVAE
    0x3: (dict(c=0), dict(c=1)),
    0x4: (dict(z=1), dict(z=0)),                    # CMOVE / CMOVNE
    0x5: (dict(z=0), dict(z=1)),
    0x6: (dict(c=1, z=0), dict(c=0, z=0)),          # CMOVBE / CMOVA
    0x7: (dict(c=0, z=0), dict(c=0, z=1)),
    0x8: (dict(s=1), dict(s=0)),                    # CMOVS / CMOVNS
    0x9: (dict(s=0), dict(s=1)),
    0xA: (dict(p=1), dict(p=0)),                    # CMOVP / CMOVNP
    0xB: (dict(p=0), dict(p=1)),
    0xC: (dict(s=1, o=0), dict(s=0, o=0)),          # CMOVL / CMOVGE
    0xD: (dict(s=0, o=0), dict(s=1, o=0)),
    0xE: (dict(z=1, s=0, o=0), dict(z=0, s=0, o=0)),  # CMOVLE / CMOVG
    0xF: (dict(z=0, s=0, o=0), dict(z=1, s=0, o=0)),
}


class Tiny:
    def __init__(self, blob, base=0x1000):
        self.blob, self.base = blob, base

    def byte_at(self, va):
        if not self.base <= va < self.base + len(self.blob):
            raise prior.Fail('fetch outside tiny code')
        return self.blob[va - self.base]


def run_prior(blob, flags=None, regs=None, mem=None):
    m = prior.Machine(Tiny(blob), {})
    m.r[0], m.r[1] = DEST, SRC
    for i, v in (regs or {}).items():
        m.r[i] = v
    for a, v in (mem or {}).items():
        m.wr(a, 8, v)
    m.f.update(z=0, s=0, c=0, o=0, p=0)
    m.f.update(flags or {})
    m.rip = 0x1000
    while m.rip < 0x1000 + len(blob):
        m.step()
    return m


class PriorCmovTests(unittest.TestCase):
    def test_all_sixteen_conditions(self):
        for cc, (taken, not_taken) in CASES.items():
            blob = bytes([0x0F, 0x40 + cc, 0xC1])  # cmovcc eax, ecx
            m = run_prior(blob, taken)
            self.assertEqual(m.r[0], SRC & 0xFFFFFFFF, hex(cc))  # 32-bit copy zero-extends
            m = run_prior(blob, not_taken)
            self.assertEqual(m.r[0], DEST, hex(cc))  # untouched, upper bits included

    def test_64bit_and_16bit_copies(self):
        m = run_prior(bytes.fromhex('480f44c1'), dict(z=1))  # cmove rax, rcx
        self.assertEqual(m.r[0], SRC)
        m = run_prior(bytes.fromhex('660f44c1'), dict(z=1))  # cmove ax, cx
        self.assertEqual(m.r[0], (DEST & ~0xFFFF) | (SRC & 0xFFFF))
        m = run_prior(bytes.fromhex('660f44c1'), dict(z=0))
        self.assertEqual(m.r[0], DEST)

    def test_memory_source_and_rex_extension(self):
        # cmove eax, [rbx]
        m = run_prior(bytes.fromhex('0f4403'), dict(z=1), regs={3: 0x5000},
                      mem={0x5000: 0xCCCCCCCC33333333})
        self.assertEqual(m.r[0], 0x33333333)
        # cmove r8, r9 (REX.W + REX.R + REX.B)
        m = run_prior(bytes.fromhex('4d0f44c1'), dict(z=1), regs={8: DEST, 9: SRC})
        self.assertEqual(m.r[8], SRC)

    def test_flags_unchanged_and_after_real_compare(self):
        flags = dict(z=1, s=1, c=1, o=1, p=1)
        m = run_prior(bytes.fromhex('0f44c1'), flags)
        self.assertEqual(m.f, flags)
        # mov ecx,5 ; mov edx,3 ; cmp ecx,edx ; cmovg eax,ecx ; cmovl edx,ecx
        m = run_prior(bytes.fromhex('b905000000' 'ba03000000' '39d1' '0f4fc1' '0f4cd1'))
        self.assertEqual(m.r[0], 5)
        self.assertEqual(m.r[2], 3)
        # mov eax,0x7fffffff ; add eax,1 (OF=SF=1) ; cmovo eax,ecx ; cmovl edx,ecx
        m = run_prior(bytes.fromhex('b8ffffff7f' '83c001' '0f40c1' '0f4cd1'), regs={2: 7})
        self.assertEqual(m.r[0], SRC & 0xFFFFFFFF)
        self.assertEqual(m.r[2], 7)  # SF == OF, so CMOVL is not taken


class FakeImage:
    def __init__(self, blob):
        self.blob = blob

    def byte(self, va):
        if not router.ROUTER <= va < router.ROUTER + len(self.blob):
            raise ValueError('unmapped read at %#x' % va)
        return self.blob[va - router.ROUTER]

    def read(self, va, n):
        return bytes(self.byte(va + i) for i in range(n))


def run_router(blob, flags=None, regs=None, mem=None):
    emu = router.Emu(FakeImage(blob), 0x86, 0, [],
                     (0x100000, 0x200000, 0x300000, 0x400000))
    emu.r[0], emu.r[1] = DEST, SRC
    for i, v in (regs or {}).items():
        emu.r[i] = v
    for a, v in (mem or {}).items():
        emu.w64(a, v)
    emu.cf = emu.zf = emu.pf = emu.sf = emu.of = False
    for k, v in (flags or {}).items():
        setattr(emu, {'c': 'cf', 'z': 'zf', 'p': 'pf', 's': 'sf', 'o': 'of'}[k], bool(v))
    while emu.rip < router.ROUTER + len(blob):
        emu.step()
    return emu


class RouterCmovTests(unittest.TestCase):
    def test_all_sixteen_conditions(self):
        for cc, (taken, not_taken) in CASES.items():
            blob = bytes([0x0F, 0x40 + cc, 0xC1])  # cmovcc eax, ecx
            emu = run_router(blob, taken)
            self.assertEqual(emu.r[0], SRC & 0xFFFFFFFF, hex(cc))
            emu = run_router(blob, not_taken)
            self.assertEqual(emu.r[0], DEST, hex(cc))

    def test_cmovae_not_taken_preserves_upper_bits(self):
        # Regression: the old CMOVAE-only branch rewrote the destination
        # at 32-bit size even when CF was set, zero-extending it.
        emu = run_router(bytes.fromhex('0f43c1'), dict(c=1))
        self.assertEqual(emu.r[0], DEST)
        emu = run_router(bytes.fromhex('0f43c1'), dict(c=0))
        self.assertEqual(emu.r[0], SRC & 0xFFFFFFFF)

    def test_64bit_memory_source_and_flags_unchanged(self):
        emu = run_router(bytes.fromhex('480f44c1'), dict(z=1))
        self.assertEqual(emu.r[0], SRC)
        emu = run_router(bytes.fromhex('0f4403'), dict(z=1), regs={3: 0x5000},
                         mem={0x5000: 0xCCCCCCCC33333333})
        self.assertEqual(emu.r[0], 0x33333333)
        emu = run_router(bytes.fromhex('0f44c1'), dict(z=1, s=1, c=1, o=1, p=1))
        self.assertTrue(emu.cf and emu.zf and emu.pf and emu.sf and emu.of)

    def test_sf_of_from_real_instructions(self):
        # mov eax,0x7fffffff ; add eax,1 (OF=SF=1) ; cmovo eax,ecx ; cmovl edx,ecx
        emu = run_router(bytes.fromhex('b8ffffff7f' '83c001' '0f40c1' '0f4cd1'),
                         regs={2: 7})
        self.assertEqual(emu.r[0], SRC & 0xFFFFFFFF)
        self.assertEqual(emu.r[2], 7)  # SF == OF, so CMOVL is not taken
        # mov ecx,3 ; mov edx,5 ; cmp ecx,edx (SF=1, OF=0) ; cmovl eax,edx ; cmovg ebx,edx
        emu = run_router(bytes.fromhex('b903000000' 'ba05000000' '39d1' '0f4cc2' '0f4fda'),
                         regs={3: 9})
        self.assertEqual(emu.r[0], 5)
        self.assertEqual(emu.r[3], 9)
        # test al,al with al=0x80 sets SF, clears OF/CF ; cmovs eax,ecx
        emu = run_router(bytes.fromhex('84c0' '0f48c1'), regs={0: 0x80})
        self.assertEqual(emu.r[0], SRC & 0xFFFFFFFF)
        self.assertTrue(emu.sf)
        self.assertFalse(emu.of)
        self.assertFalse(emu.cf)

    def test_adc_sbb_carry_in_overflow_feeding_cmovo(self):
        # ADC a=0x80000000, b=0x7fffffff, CF=1: result 0, OF=0 on
        # hardware (signed sum is exactly 0), so CMOVO is not taken
        # and CMOVNO is.  Folding CF into the addend for OF would
        # wrongly give OF=1 here.
        # mov eax,0x80000000 ; adc eax,0x7fffffff ; cmovo edx,ecx ; cmovno ebx,ecx
        emu = run_router(bytes.fromhex('b800000080' '15ffffff7f' '0f40d1' '0f41d9'),
                         dict(c=1), regs={2: 7, 3: 9})
        self.assertEqual(emu.r[0], 0)
        self.assertFalse(emu.of)
        self.assertTrue(emu.cf)
        self.assertEqual(emu.r[2], 7)
        self.assertEqual(emu.r[3], SRC & 0xFFFFFFFF)
        # ADC a=0x7fffffff, b=0, CF=1: result 0x80000000, OF=1.
        # mov eax,0x7fffffff ; adc eax,0 ; cmovo edx,ecx
        emu = run_router(bytes.fromhex('b8ffffff7f' '83d000' '0f40d1'),
                         dict(c=1), regs={2: 7})
        self.assertEqual(emu.r[0], 0x80000000)
        self.assertTrue(emu.of)
        self.assertEqual(emu.r[2], SRC & 0xFFFFFFFF)
        # SBB a=0x80000000, b=0, CF=1: result 0x7fffffff, OF=1.
        # mov eax,0x80000000 ; sbb eax,0 ; cmovo edx,ecx
        emu = run_router(bytes.fromhex('b800000080' '83d800' '0f40d1'),
                         dict(c=1), regs={2: 7})
        self.assertEqual(emu.r[0], 0x7FFFFFFF)
        self.assertTrue(emu.of)
        self.assertEqual(emu.r[2], SRC & 0xFFFFFFFF)
        # SBB a=0, b=0x7fffffff, CF=1: result 0x80000000, OF=0
        # (signed result is exactly -2**31), so CMOVNO is taken.
        # mov eax,0 ; sbb eax,0x7fffffff ; cmovo edx,ecx ; cmovno ebx,ecx
        emu = run_router(bytes.fromhex('b800000000' '1dffffff7f' '0f40d1' '0f41d9'),
                         dict(c=1), regs={2: 7, 3: 9})
        self.assertEqual(emu.r[0], 0x80000000)
        self.assertFalse(emu.of)
        self.assertEqual(emu.r[2], 7)
        self.assertEqual(emu.r[3], SRC & 0xFFFFFFFF)

    def test_not_taken_cmov_memory_source_not_read(self):
        # Pinned behaviour: a not-taken CMOVcc does not read its
        # memory source, so an unmapped source address does not
        # fault here (hardware may fault); destination is unchanged.
        emu = run_router(bytes.fromhex('0f4403'), dict(z=0), regs={3: 0x999999})
        self.assertEqual(emu.r[0], DEST)
        m = run_prior(bytes.fromhex('0f4403'), dict(z=0), regs={3: 0x999999})
        self.assertEqual(m.r[0], DEST)

if __name__ == '__main__':
    unittest.main()
