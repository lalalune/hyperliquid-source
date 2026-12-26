import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import action_router_115 as router  # noqa: E402
import action_tag_tables_115 as tag  # noqa: E402

VA = 0x1000
FULL = (1 << 64) - 1


class Image:
    def __init__(self, code):
        self.code = code.ljust(16, b"\x90")

    def byte(self, va):
        return self.code[va - VA]

    def read(self, va, n):
        return bytes(self.byte(va + i) for i in range(n))


class TagMem:
    def __init__(self, code):
        self.image = Image(code)
        self.data = {}

    def u(self, va, n):
        return int.from_bytes(
            bytes(self.data.get(va + i, 0) for i in range(n)), "little")

    def w(self, va, n, val):
        for i in range(n):
            self.data[va + i] = (val >> (8 * i)) & 0xFF

    def _find(self, va, n):
        return None, 0


def run_router(code, rcx=0x1234):
    emu = router.Emu.__new__(router.Emu)
    emu.img = Image(code)
    emu.mem = {}
    emu.r = [0] * 16
    emu.r[0] = FULL
    emu.r[1] = rcx
    emu.cf = emu.zf = emu.pf = emu.sf = emu.of = True
    emu.rip = VA
    emu.visited = set()
    emu.trace = []
    emu.step()
    return emu


def run_tag(code, rcx=0x1234):
    emu = tag.Emu.__new__(tag.Emu)
    emu.mem = TagMem(code)
    emu.r = [0] * 16
    emu.xmm = [0] * 16
    emu.r[0] = FULL
    emu.r[1] = rcx
    emu.cf = emu.zf = emu.pf = emu.sf = emu.of = 1
    emu.calls = []
    emu.rip = VA
    emu.done = False
    emu.steps = 0
    emu.step()
    return emu


RUNNERS = (run_router, run_tag)


class MovzxWordTests(unittest.TestCase):
    def test_dword_form_zero_extends_word(self):
        # 0F B7 C1 = movzwl %cx, %eax: the full word is taken
        # (not just CL) and the upper half of RAX is cleared.
        for run in RUNNERS:
            with self.subTest(run=run.__name__):
                emu = run(bytes.fromhex("0fb7c1"))
                self.assertEqual(emu.r[0], 0x1234)
                self.assertEqual(emu.rip, VA + 3)

    def test_qword_form_zero_extends_word(self):
        # 48 0F B7 C1 = movzwq %cx, %rax.
        for run in RUNNERS:
            with self.subTest(run=run.__name__):
                emu = run(bytes.fromhex("480fb7c1"), rcx=0xFFFF)
                self.assertEqual(emu.r[0], 0xFFFF)
                self.assertEqual(emu.rip, VA + 4)

    def test_memory_source_and_flags_untouched(self):
        # 0F B7 01 = movzwl (%rcx), %eax with the word 0xBEEF in
        # memory; MOVZX moves no flags.
        for run in RUNNERS:
            with self.subTest(run=run.__name__):
                emu = self._run_mem(run)
                self.assertEqual(emu.r[0], 0xBEEF)
                self.assertTrue(emu.cf)
                self.assertTrue(emu.zf)

    def _run_mem(self, run):
        code = bytes.fromhex("0fb701")
        if run is run_router:
            emu = router.Emu.__new__(router.Emu)
            emu.img = Image(code)
            emu.mem = {0x2000: 0xEF, 0x2001: 0xBE}
            emu.r = [0] * 16
            emu.r[0] = FULL
            emu.r[1] = 0x2000
            emu.cf = emu.zf = emu.pf = emu.sf = emu.of = True
            emu.rip = VA
            emu.visited = set()
            emu.trace = []
        else:
            emu = tag.Emu.__new__(tag.Emu)
            emu.mem = TagMem(code)
            emu.mem.data = {0x2000: 0xEF, 0x2001: 0xBE}
            emu.r = [0] * 16
            emu.xmm = [0] * 16
            emu.r[0] = FULL
            emu.r[1] = 0x2000
            emu.cf = emu.zf = emu.pf = emu.sf = emu.of = 1
            emu.calls = []
            emu.rip = VA
            emu.done = False
            emu.steps = 0
        emu.step()
        return emu

    def test_byte_sibling_still_works(self):
        # 0F B6 C1 = movzbl %cl, %eax (the pre-existing form).
        for run in RUNNERS:
            with self.subTest(run=run.__name__):
                emu = run(bytes.fromhex("0fb6c1"))
                self.assertEqual(emu.r[0], 0x34)
                self.assertEqual(emu.rip, VA + 3)


if __name__ == "__main__":
    unittest.main()
