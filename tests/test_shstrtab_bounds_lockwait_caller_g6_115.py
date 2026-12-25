import pathlib
import struct
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import node115_lockwait_caller_1site_resolver_noloader  # noqa: E402
import node115_lockwait_caller_1site_resolver_noloader_dead_duff  # noqa: E402
import node115_lockwait_caller_1site_resolver_noloader_dead_duff_q28  # noqa: E402
import node115_lockwait_caller_1site_resolver_noloader_dead_duff_q30  # noqa: E402
import node115_lockwait_caller_1site_resolver_noloader_dead_duff_q38  # noqa: E402

MODS = (node115_lockwait_caller_1site_resolver_noloader, node115_lockwait_caller_1site_resolver_noloader_dead_duff, node115_lockwait_caller_1site_resolver_noloader_dead_duff_q28, node115_lockwait_caller_1site_resolver_noloader_dead_duff_q30, node115_lockwait_caller_1site_resolver_noloader_dead_duff_q38,)


def _build_elf(unterminated=False, oob_name=False):
    # Minimal ELF64 with .shstrtab (idx 1) and .text (idx 2), followed by trailing bytes + NUL
    shstr = b"\x00.shstrtab\x00.text" if unterminated else b"\x00.shstrtab\x00.text\x00"
    off_shstr = 64
    trailer = b"LEAKED_TRAILING\x00"
    shoff = off_shstr + len(shstr) + len(trailer)

    def shdr(name, typ, flags, addr, off, size):
        return struct.pack("<IIQQQQIIQQ", name, typ, flags, addr, off, size, 0, 0, 1, 0)

    text_name_off = len(shstr) + 1 if oob_name else shstr.index(b".text")
    shdrs = (
        shdr(0, 0, 0, 0, 0, 0)
        + shdr(shstr.index(b".shstrtab"), 3, 0, 0, off_shstr, len(shstr))
        + shdr(text_name_off, 1, 6, 0x1000, 0, 0)
    )
    ehdr = (
        b"\x7fELF\x02\x01\x01" + b"\x00" * 9
        + struct.pack("<HHIQQQIHHHHHH", 3, 62, 1, 0, 0, shoff, 0, 64, 56, 0, 64, 3, 1)
    )
    return ehdr + shstr + trailer + shdrs


class TestLockwaitSectionsShstrtabBounds(unittest.TestCase):
    def test_rejects_unterminated_and_oob_shstrtab_names(self):
        good = _build_elf(unterminated=False, oob_name=False)
        unterm = _build_elf(unterminated=True, oob_name=False)
        oob = _build_elf(unterminated=False, oob_name=True)
        for mod in MODS:
            secs = mod.sections(good)
            self.assertIn(".text", secs, mod.__name__)
            with self.assertRaises(ValueError, msg=mod.__name__):
                mod.sections(unterm)
            with self.assertRaises(ValueError, msg=mod.__name__):
                mod.sections(oob)


if __name__ == "__main__":
    unittest.main()
