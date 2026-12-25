import pathlib
import struct
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import dispatcher_4000_exit_static  # noqa: E402
import dispatcher_400_exit_static  # noqa: E402
import dispatcher_sign_exit_static  # noqa: E402

MODS = (dispatcher_4000_exit_static, dispatcher_400_exit_static, dispatcher_sign_exit_static)


def _build_elf(shstr=b"\x00.shstrtab\x00", sh_name_override=None, shstr_type=3):
    off_shstr = 64
    trailer = b"LEAKED\x00"
    shoff = off_shstr + len(shstr) + len(trailer)
    name_idx = 1 if sh_name_override is None else sh_name_override

    def shdr(name, typ, flags, addr, off, size):
        return struct.pack("<IIQQQQIIQQ", name, typ, flags, addr, off, size, 0, 0, 1, 0)

    shdrs = shdr(0, 0, 0, 0, 0, 0) + shdr(name_idx, shstr_type, 0, 0, off_shstr, len(shstr))
    ehdr = (
        b"\x7fELF\x02\x01\x01" + b"\x00" * 9
        + struct.pack("<HHIQQQIHHHHHH", 3, 62, 1, 0, 0, shoff, 0, 64, 56, 0, 64, 2, 1)
    )
    return ehdr + shstr + trailer + shdrs


class TestDispatcherSectionsShstrtabBounds(unittest.TestCase):
    def test_valid_and_unterminated_shstrtab(self):
        good = _build_elf(shstr=b"\x00.shstrtab\x00")
        unterm = _build_elf(shstr=b"\x00.shstrtab")
        oob = _build_elf(shstr=b"\x00.shstrtab\x00", sh_name_override=99)
        bad_type = _build_elf(shstr=b"\x00.shstrtab\x00", shstr_type=1)
        for mod in MODS:
            secs = mod.sections(good)
            self.assertEqual(secs[1]["name"], ".shstrtab", mod.__name__)
            with self.assertRaises(ValueError, msg=mod.__name__):
                mod.sections(unterm)
            with self.assertRaises(ValueError, msg=mod.__name__):
                mod.sections(oob)
            with self.assertRaises(ValueError, msg=mod.__name__):
                mod.sections(bad_type)


if __name__ == "__main__":
    unittest.main()
