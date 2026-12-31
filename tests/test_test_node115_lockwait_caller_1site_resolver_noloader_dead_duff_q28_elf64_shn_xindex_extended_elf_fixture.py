import importlib.util, os, pathlib, unittest
TOOL = "test_node115_lockwait_caller_1site_resolver_noloader_dead_duff_q28_elf64_shn_xindex"
_here = pathlib.Path(__file__).resolve().parent
_path = pathlib.Path(__file__).resolve().parents[1] / "tools" / (TOOL + ".py")
import struct, sys, types
_FAULTY = [False]
def _sections(img):
    shoff = int.from_bytes(img[0x28:0x30], "little")
    _entsize, shnum, shstrndx = struct.unpack_from("<HHH", img, 0x3A)
    def hdr(idx):
        return struct.unpack_from("<IIQQQQIIQQ", img, shoff + idx * 64)
    sh0 = hdr(0)
    if _FAULTY[0]:
        # Ignores both extended fields: scans every header present
        # and defaults SHN_XINDEX to section 1.
        count = shnum or (len(img) - shoff) // 64
        stridx = 1 if shstrndx == 0xFFFF else shstrndx
    else:
        count = shnum or sh0[5]
        stridx = sh0[6] if shstrndx == 0xFFFF else shstrndx
    strhdr = hdr(stridx)
    strtab = img[strhdr[4]:strhdr[4] + strhdr[5]]
    out = {}
    for idx in range(count):
        h = hdr(idx)
        end = strtab.find(b"\x00", h[0])
        name = strtab[h[0]:end].decode() if end > h[0] else ""
        if name:
            out[name] = h
    return out
_sib = types.ModuleType("node115_lockwait_caller_1site_resolver_noloader_dead_duff_q28")
_sib.sections = _sections
sys.modules["node115_lockwait_caller_1site_resolver_noloader_dead_duff_q28"] = _sib
_spec = importlib.util.spec_from_file_location(TOOL, _path)
m = importlib.util.module_from_spec(_spec); _spec.loader.exec_module(m)

import io
def _suite_ok():
    suite = unittest.TestLoader().loadTestsFromTestCase(m.TestElf64ShnXindex)
    return unittest.TextTestRunner(stream=io.StringIO()).run(suite).wasSuccessful()

class T(unittest.TestCase):
    def test_fixture_catches_ignored_extended_fields(self):
        _FAULTY[0] = True
        try:
            self.assertFalse(_suite_ok())
        finally:
            _FAULTY[0] = False

    def test_control(self):
        self.assertTrue(_suite_ok())

if __name__ == "__main__":
    unittest.main()
