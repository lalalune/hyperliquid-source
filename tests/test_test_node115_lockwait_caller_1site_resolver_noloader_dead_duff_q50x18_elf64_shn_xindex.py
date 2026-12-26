import importlib.util
import struct
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT), str(ROOT / 'tools')]
_spec = importlib.util.spec_from_file_location('test_node115_lockwait_caller_1site_resolver_noloader_dead_duff_q50x18_elf64_shn_xindex', ROOT / 'tools' / 'test_node115_lockwait_caller_1site_resolver_noloader_dead_duff_q50x18_elf64_shn_xindex.py')
packet = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(packet)

def make_elf(secs):
    names = b"\0"; offs = []
    for s in secs:
        offs.append(len(names)); names += s[0].encode() + b"\0"
    shstr_off = len(names); names += b".shstrtab\0"
    body = bytearray(64); body[:6] = b"\x7fELF\x02\x01"; rows = []
    for s, no in zip(secs, offs):
        n, t, f, a, blob, link = s[:6]
        size = s[6] if len(s) > 6 else len(blob)
        off = len(body); body += blob; rows.append((no, t, f, a, off, size, link))
    shstr_file = len(body); body += names; shoff = len(body)
    allrows = [(0,0,0,0,0,0,0)] + rows + [(shstr_off,3,0,0,shstr_file,len(names),0)]
    for no,t,f,a,off,size,link in allrows:
        body += struct.pack("<IIQQQQIIQQ", no,t,f,a,off,size,link,0,1,0)
    struct.pack_into("<Q", body, 40, shoff)
    struct.pack_into("<HHH", body, 58, 64, len(allrows), len(allrows)-1)
    return bytes(body)


class ExactSectionTableTests(unittest.TestCase):
    def _run_case(self, sections_fn):
        orig = packet.m.sections
        packet.m.sections = sections_fn
        try:
            case = packet.TestElf64ShnXindex(
                "test_extended_e_shstrndx_shn_xindex_uses_sh0_link")
            case.test_extended_e_shstrndx_shn_xindex_uses_sh0_link()
        finally:
            packet.m.sections = orig

    def test_exact_table_accepted(self):
        self._run_case(lambda img: {"": (0,) * 10,
                                    ".shstrtab": (1, 3, 0, 0, 64, 11, 0, 0, 1, 0)})

    def test_extra_section_rejected(self):
        # A sections() regression that invents an extra section (or
        # misreads e_shnum and returns a bogus row) passed the old
        # assertIn-only check.
        with self.assertRaises(AssertionError):
            self._run_case(lambda img: {"": (0,) * 10,
                                        ".shstrtab": (1, 3, 0, 0, 64, 11, 0, 0, 1, 0),
                                        ".bogus": (1, 1, 0, 0, 0, 0, 0, 0, 1, 0)})

    def test_wrong_shstrtab_row_rejected(self):
        with self.assertRaises(AssertionError):
            self._run_case(lambda img: {"": (0,) * 10,
                                        ".shstrtab": (1, 1, 0, 0, 64, 11, 0, 0, 1, 0)})

if __name__ == '__main__':
    unittest.main()
