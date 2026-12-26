import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import action_wire_gov_vote_codec_115 as gov  # noqa: E402
import action_wire_vote_weight_writer_115 as vote  # noqa: E402

VA = 0x1000
MODULES = (gov, vote)
RAX, RCX, RBX = 0, 1, 3


class Image:
    def __init__(self, blob):
        self.blob = blob
        self.cache = {}

    def read(self, va, n):
        return self.blob[va - VA:va - VA + n]


def decode(mod, code):
    return mod.decode(Image(code.ljust(16, b"\x90")), VA)


def run(mod, code, rax=0, rcx=0, mem=None):
    emu = mod.Machine(Image(code + b"\xc3"), {})
    emu.regs[RAX] = rax
    emu.regs[RCX] = rcx
    emu.regs[RBX] = 0x2000_0000
    if mem is not None:
        emu.store(0x2000_0000, mem, 8)
    emu.zf = emu.cf = emu.sf = emu.of = True  # MOVSX touches no flags
    if hasattr(emu, "pf"):
        emu.pf = True
    emu.run(VA)
    return emu


class MovsxTests(unittest.TestCase):
    def test_decode_forms(self):
        # Encodings confirmed with gcc/objdump (movsbl/movswl/movsbq/movsww).
        forms = (("0fbec0", "movsx8", 4), ("0fbfc0", "movsx16", 4),
                 ("480fbec0", "movsx8", 8), ("480fbfc0", "movsx16", 8),
                 ("660fbec0", "movsx8", 2), ("660fbfc0", "movsx16", 2),
                 ("0fbe00", "movsx8", 4), ("0fbf03", "movsx16", 4))
        for mod in MODULES:
            for code, op, size in forms:
                row = decode(mod, bytes.fromhex(code))
                self.assertEqual((row.op, row.size), (op, size))
            # Sibling MOVZX forms still decode.
            self.assertEqual(decode(mod, bytes.fromhex("0fb6c0")).op, "movzx8")
            self.assertEqual(decode(mod, bytes.fromhex("0fb7c0")).op, "movzx16")
            # Legacy high-byte source without REX stays refused, as MOVZX8.
            with self.assertRaises(mod.Reject):
                decode(mod, bytes.fromhex("0fbec4"))  # movsx eax, ah

    def test_execute_sign_extend(self):
        for mod in MODULES:
            # Byte source: 0x80 -> 0xffffff80 (32-bit dest zero-extends),
            # 0x7f stays positive; REX.W sign-extends all the way to 64.
            emu = run(mod, bytes.fromhex("0fbec1"), rcx=0x80)  # movsx eax, cl
            self.assertEqual(emu.regs[RAX], 0xFFFFFF80)
            emu = run(mod, bytes.fromhex("0fbec1"), rcx=0x7F)
            self.assertEqual(emu.regs[RAX], 0x7F)
            emu = run(mod, bytes.fromhex("480fbec1"), rcx=0x80)
            self.assertEqual(emu.regs[RAX], 0xFFFFFFFFFFFFFF80)
            # Word source: 0x8000 -> 0xffff8000 / 64-bit all-ones high half.
            emu = run(mod, bytes.fromhex("0fbfc1"), rcx=0x12348000)
            self.assertEqual(emu.regs[RAX], 0xFFFF8000)
            emu = run(mod, bytes.fromhex("480fbfc1"), rcx=0x8000)
            self.assertEqual(emu.regs[RAX], 0xFFFFFFFFFFFF8000)
            emu = run(mod, bytes.fromhex("0fbfc1"), rcx=0x7FFF)
            self.assertEqual(emu.regs[RAX], 0x7FFF)
            # 66h dest is 16-bit: sign-fill within the word, upper bits kept.
            emu = run(mod, bytes.fromhex("660fbec1"), rax=0x1234567800000000,
                      rcx=0x80)
            self.assertEqual(emu.regs[RAX], 0x123456780000FF80)
            # Memory sources.
            emu = run(mod, bytes.fromhex("0fbe03"), mem=0x80)  # movsx eax,[rbx]
            self.assertEqual(emu.regs[RAX], 0xFFFFFF80)
            emu = run(mod, bytes.fromhex("0fbf03"), mem=0x8001)
            self.assertEqual(emu.regs[RAX], 0xFFFF8001)
            # Flags untouched.
            self.assertTrue(emu.zf and emu.cf and emu.sf and emu.of)
            if hasattr(emu, "pf"):
                self.assertTrue(emu.pf)


if __name__ == "__main__":
    unittest.main()
