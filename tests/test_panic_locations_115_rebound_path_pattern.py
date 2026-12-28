import importlib.util, os, pathlib, unittest
TOOL = "panic_locations_115"
_here = pathlib.Path(__file__).resolve().parent
_path = pathlib.Path(__file__).resolve().parents[1] / "tools" / (TOOL + ".py")
# Stub the sibling modules / build.py the script loads at import,
# and keep its argv loop empty.
import importlib.machinery, re, struct, sys, types
_bp = types.ModuleType("byte_progress")
_bp.load_registry = lambda root: {"windows": []}
sys.modules.setdefault("byte_progress", _bp)
_cap = types.ModuleType("capstone")
_cap.CS_ARCH_X86 = 1
_cap.CS_MODE_64 = 2
class _Cs:
    def __init__(self, *a):
        pass
    def disasm(self, data, addr):
        return []
_cap.Cs = _Cs
sys.modules.setdefault("capstone", _cap)
_real_spec = importlib.util.spec_from_file_location
def _fake_spec(name, loc, *a, **k):
    if name != "fclamp":
        return _real_spec(name, loc, *a, **k)
    class _Target:
        rel = {}
        def at(self, s, n):
            return b"\x00" * n
    class _Loader:
        def create_module(self, spec):
            return types.ModuleType(spec.name)
        def exec_module(self, module):
            module.Target = _Target
    spec = importlib.machinery.ModuleSpec(name, loader=_Loader())
    return spec
_argv = sys.argv
sys.argv = [sys.argv[0]]
importlib.util.spec_from_file_location = _fake_spec
try:
    _spec = importlib.util.spec_from_file_location(TOOL, _path)
    m = importlib.util.module_from_spec(_spec); _spec.loader.exec_module(m)
finally:
    importlib.util.spec_from_file_location = _real_spec
    sys.argv = _argv

def _install(path):
    class _Ins:
        address = 0x1000
        size = 7
        op_str = "[rip + 0x10]"
    class _Md:
        def disasm(self, data, addr):
            return [_Ins()]
    class _T:
        rel = {0x1017: 0x2000}
        def at(self, s, n):
            if s == 0x2000:
                return (path + b"\x00" * 200)[:n]
            if s == 0x1017 + 8:
                return struct.pack("<QII", len(path), 3, 5)
            return b"\x00" * n
    m.md = _Md()
    m.T = _T()

class T(unittest.TestCase):
    def test_rebound_path_pattern(self):
        _install(b"not-a-location.txt")
        orig = m.PATH
        m.PATH = re.compile(rb".*")
        try:
            self.assertEqual(m.locs(0x1000, 7), [])
        finally:
            m.PATH = orig

    def test_well_formed_control(self):
        _install(b"l1/foo.rs")
        self.assertEqual(m.locs(0x1000, 7), [("l1/foo.rs", 3, 5)])
        _install(b"not-a-location.txt")
        self.assertEqual(m.locs(0x1000, 7), [])
