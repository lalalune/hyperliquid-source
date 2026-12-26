"""PSHUFHW (F3 0F 70 /r ib) in the ledger-maps and ledger-push #115
evaluators: the low qword is copied from the source and the high four
words are shuffled from the source high words by the imm8 selectors.
The sibling PSHUFD (66 0F 70) and PSHUFLW (F2 0F 70) already execute;
the F3 form was rejected as an unlisted opcode."""
import importlib.util
import pathlib
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]


def load(name):
    spec = importlib.util.spec_from_file_location(name, ROOT / "tools" / (name + ".py"))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


MODS = [load("ledger_maps_115"), load("ledger_push_115")]
SRC = bytes(range(0x10, 0x20))
DST = bytes(range(0x00, 0x10))


def run(mod, code, dest=1):
    """Decode and execute one instruction, then a ret, in both tools."""
    ins = mod.decode_one(code + b"\x90" * 8, 0, 0x1000)
    ret = mod.decode_one(b"\xc3", 0, 0x1000 + ins.size)
    m = mod.Machine(None, [ins, ret])
    arena = m.arena(0x1000)
    m.regs[3] = arena.base  # rbx
    m.regs[4] = arena.base + 0x800  # rsp, holding the return address
    m.store(arena.base + 0x800, 8, 0x1000 + ins.size)
    for i in range(32):
        m.store(arena.base + i, 1, 0x40 + i)
    for reg in range(16):
        m.xmm[reg] = [int.from_bytes(DST[:8], "little"),
                      int.from_bytes(DST[8:], "little")]
    for reg in (1, 2, 9, 10):
        if reg != dest:
            m.xmm[reg] = [int.from_bytes(SRC[:8], "little"),
                          int.from_bytes(SRC[8:], "little")]
    m.cf = m.zf = m.sf = m.of = m.pf = True
    m.run(0x1000)
    return m


def xmm(m, reg):
    lo, hi = m.xmm[reg]
    return lo.to_bytes(8, "little") + hi.to_bytes(8, "little")


class Pshufhw(unittest.TestCase):
    def both(self, code, **kw):
        return [run(mod, bytes.fromhex(code), **kw) for mod in MODS]

    def test_siblings_still_execute(self):
        for m in self.both("660f70ca1b"):  # pshufd xmm1, xmm2, 0x1b
            self.assertEqual(xmm(m, 1).hex(), "1c1d1e1f18191a1b1415161710111213")
        for m in self.both("f20f70ca1b"):  # pshuflw xmm1, xmm2, 0x1b
            self.assertEqual(xmm(m, 1).hex(), "161714151213101118191a1b1c1d1e1f")

    def test_register_shuffle(self):
        # imm 0x1b reverses the high words; the low qword is the
        # source's, not the destination's (native _mm_shufflehi_epi16).
        for m in self.both("f30f70ca1b"):
            self.assertEqual(xmm(m, 1).hex(), "10111213141516171e1f1c1d1a1b1819")
            self.assertTrue(m.cf and m.zf and m.sf and m.of and m.pf)
        # imm 0xe4 is the identity shuffle; imm 0x00 broadcasts word 4.
        for m in self.both("f30f70cae4"):
            self.assertEqual(xmm(m, 1), SRC)
        for m in self.both("f30f70ca00"):
            self.assertEqual(xmm(m, 1).hex(), "10111213141516171819181918191819")

    def test_memory_rex_and_self_source(self):
        # pshufhw xmm0, [rbx], 0xe4: memory holds 0x40..0x4f.
        for m in self.both("f30f7003e4", dest=0):
            self.assertEqual(xmm(m, 0), bytes(range(0x40, 0x50)))
        # REX.R extends the destination to xmm9, REX.B the source to xmm10.
        for m in self.both("f3440f70ca1b", dest=9):
            self.assertEqual(xmm(m, 9).hex(), "10111213141516171e1f1c1d1a1b1819")
        for m in self.both("f3410f70ca1b"):
            self.assertEqual(xmm(m, 1).hex(), "10111213141516171e1f1c1d1a1b1819")
        # Self-source reads the destination before writing it.
        for mod in MODS:
            m = run(mod, bytes.fromhex("f30f70c91b"), dest=2)
            m.xmm[1] = [int.from_bytes(SRC[:8], "little"),
                        int.from_bytes(SRC[8:], "little")]
            ins = mod.decode_one(bytes.fromhex("f30f70c91b") + b"\x90" * 8, 0, 0x1000)
            m.code = {0x1000: ins, 0x1000 + ins.size: mod.decode_one(b"\xc3", 0, 0x1000 + ins.size)}
            m.run(0x1000)
            self.assertEqual(xmm(m, 1).hex(), "10111213141516171e1f1c1d1a1b1819")

    def test_refusals(self):
        for mod in MODS:
            # No mandatory prefix is MMX PSHUFW; lock and address-size
            # prefixes are not modelled.  All stay unlisted opcodes.
            for code in ("0f70ca1b", "f0f30f70ca1b", "67f30f7003e4"):
                with self.assertRaises(mod.EvidenceError, msg=code):
                    mod.decode_one(bytes.fromhex(code) + b"\x90" * 8, 0, 0x1000)
            # An unaligned m128 source faults before the destination moves.
            with self.assertRaises(mod.Unmodelled):
                run(mod, bytes.fromhex("f30f704301e4"), dest=0)


if __name__ == "__main__":
    unittest.main()
