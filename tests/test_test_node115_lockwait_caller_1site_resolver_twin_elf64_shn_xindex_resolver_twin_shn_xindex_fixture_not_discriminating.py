import importlib.util, io, os, pathlib, struct, sys, types, unittest
TOOL = "test_node115_lockwait_caller_1site_resolver_twin_elf64_shn_xindex"
_here = pathlib.Path(__file__).resolve().parent
_path = pathlib.Path(__file__).resolve().parents[1] / "tools" / (TOOL + ".py")

_mode = {"v": "correct"}
_stub = types.ModuleType("node115_lockwait_caller_1site_resolver_twin")
def _sections(elf):
    shoff = struct.unpack_from("<Q", elf, 0x28)[0]
    _entsize, e_shnum, e_shstrndx = struct.unpack_from("<HHH", elf, 0x3A)
    headers = []
    off = shoff
    while off + 64 <= len(elf):
        headers.append(struct.unpack_from("<IIQQQQIIQQ", elf, off)); off += 64
    if _mode["v"] == "correct":
        count = e_shnum or headers[0][5]
        shstr = headers[0][6] if e_shstrndx == 0xFFFF else e_shstrndx
    else:  # wrong: scan to EOF, default SHN_XINDEX to section 1
        count = len(headers)
        shstr = 1 if e_shstrndx == 0xFFFF else e_shstrndx
    headers = headers[:count]
    strhdr = headers[shstr]
    strtab = elf[strhdr[4]:strhdr[4] + strhdr[5]]
    secs = {}
    for h in headers:
        name = strtab[h[0]:].split(b"\x00")[0].decode() if h[0] < len(strtab) else ""
        secs[name] = h
    return secs
_stub.sections = _sections
sys.modules["node115_lockwait_caller_1site_resolver_twin"] = _stub

_spec = importlib.util.spec_from_file_location(TOOL, _path)
m = importlib.util.module_from_spec(_spec); _spec.loader.exec_module(m)
def _suite_ok():
    suite = unittest.TestLoader().loadTestsFromModule(m)
    return unittest.TextTestRunner(stream=io.StringIO(), verbosity=0).run(suite).wasSuccessful()
class T(unittest.TestCase):
    def test_defect_wrong_implementation_is_caught(self):
        # A sections() that scans section headers to EOF and defaults SHN_XINDEX to section 1 passes the base fixture (sh0_size equals the headers present, sh0_link=1) but must fail the patched one (trailing .extra header, decoy strtab at section 1).
        _mode["v"] = "wrong"
        self.assertFalse(_suite_ok())
    def test_well_formed_control(self):
        _mode["v"] = "correct"
        self.assertTrue(_suite_ok())
