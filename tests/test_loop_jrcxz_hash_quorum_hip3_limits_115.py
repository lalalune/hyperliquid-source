import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import hash_quorum_state_wire_115 as quorum  # noqa: E402
import hip3_limits_schema_codec_115 as limits  # noqa: E402

MODULES = (quorum, limits)
VA = 0x1000


class FakeImage:
    def __init__(self, code):
        self.blob = (code + b"\xc3").ljust(32, b"\x90")
        self.cache = {}
        self.reloc = {}

    def read(self, va, n):
        return self.blob[va - VA:va - VA + n]


def decode(mod, code):
    return mod.decode(FakeImage(code), VA)


def run(mod, code, rcx, zf=False):
    emu = mod.Machine(FakeImage(code), {})
    emu.regs[1] = rcx
    emu.zf = zf
    emu.cf = True
    emu.run(VA)
    return emu


class LoopJrcxzTests(unittest.TestCase):
    """LOOP/LOOPE/LOOPNE/JRCXZ (E2/E1/E0/E3 rel8).

    Encoding verified with gcc/objdump: loop = e2 fe, loope =
    e1 fc, loopne = e0 fa, jrcxz = e3 f8 (rel8 to self).  Both
    tools decoded the sibling rel8 Jcc/JMP forms but raised
    unsupported opcode 0xe0-0xe3 for the RCX-counted branches.
    LOOP forms decrement RCX (64-bit wrap) then branch while
    nonzero (LOOPE/LOOPNE also test ZF); JRCXZ branches on
    RCX == 0 without decrementing; flags are unchanged.
    """

    def test_decode(self):
        cases = (("e2fe", "loop"), ("e1fe", "loope"),
                 ("e0fe", "loopne"), ("e3fe", "jrcxz"),
                 ("e210", "loop"))
        for mod in MODULES:
            for code, op in cases:
                with self.subTest(module=mod.__name__, code=code):
                    ins = decode(mod, bytes.fromhex(code))
                    rel = int.from_bytes(bytes.fromhex(code)[1:],
                                         "little", signed=True)
                    self.assertEqual((ins.op, ins.length, ins.target),
                                     (op, 2, VA + 2 + rel))

    def test_loop_counts_down(self):
        # inc rax (48 ff c0); loop -5; ret -- body runs RCX times.
        code = bytes.fromhex("48ffc0" "e2fb")
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                emu = run(mod, code, rcx=3)
                self.assertEqual((emu.regs[0], emu.regs[1]), (3, 0))
                self.assertTrue(emu.cf)  # flags untouched by loop
                # RCX=0 wraps to 2**64-1: one pass, then branch taken
                # would loop ~forever, so check a single loop step
                # falling through only via jrcxz below instead.
                emu = run(mod, bytes.fromhex("e303" "48ffc0"), rcx=0)
                self.assertEqual((emu.regs[0], emu.regs[1]), (0, 0))
                emu = run(mod, bytes.fromhex("e303" "48ffc0"), rcx=5)
                self.assertEqual((emu.regs[0], emu.regs[1]), (1, 5))

    def test_loope_loopne_zf(self):
        # loope/loopne +3 over inc rax; ret.  RCX=2 -> decrements
        # to 1 (nonzero), so ZF alone decides the branch.
        for mod in MODULES:
            for code, zf, rax in (("e103", True, 0), ("e103", False, 1),
                                  ("e003", True, 1), ("e003", False, 0)):
                with self.subTest(module=mod.__name__, code=code, zf=zf):
                    emu = run(mod, bytes.fromhex(code + "48ffc0"),
                              rcx=2, zf=zf)
                    self.assertEqual((emu.regs[0], emu.regs[1]), (rax, 1))
                    if rax == 0:  # branch taken: ZF untouched
                        self.assertEqual(emu.zf, zf)
            # RCX=1 decrements to 0: never branches, either ZF.
            for code in ("e103", "e003", "e203"):
                with self.subTest(module=mod.__name__, code=code):
                    emu = run(mod, bytes.fromhex(code + "48ffc0"),
                              rcx=1, zf=True)
                    self.assertEqual((emu.regs[0], emu.regs[1]), (1, 0))

    def test_refused_forms(self):
        for mod in MODULES:
            for code in ("66e2fe",   # 66h prefix
                         "48e2fe",   # REX prefix
                         "f2e2fe",   # REPNE prefix
                         "f3e2fe",   # REP prefix
                         "67e2fe",   # address-size (ECX count)
                         "67e3fe"):
                with self.subTest(module=mod.__name__, code=code):
                    with self.assertRaises(mod.Reject):
                        decode(mod, bytes.fromhex(code))


if __name__ == "__main__":
    unittest.main()
