import importlib.util, os, pathlib, unittest
TOOL = "test_tracker_lookup_watermark_115_vex_jcc"
_here = pathlib.Path(__file__).resolve().parent
_path = pathlib.Path(__file__).resolve().parents[1] / "tools" / (TOOL + ".py")

import sys, types, io, tempfile

def _sib_src():
    return (
        "class _Cpu:\n"
        "    @staticmethod\n"
        "    def decode(data, off, va):\n"
        "        b = data[off]\n"
        "        if b in (0x74, 0x75): return (2, 'jcc', {0x74: 0, 0x75: 1}[b])\n"
        "        if b == 0x0f and 0x80 <= data[off+1] <= 0x8f: return (6, 'jcc', {0x84: 6, 0x85: 3, 0x8f: 9}[data[off+1]])\n"
        "        if b == 0x0f: return (3, 'other', None)\n"
        "        if b == 0xc4: return (5, 'other', None)\n"
        "        return (1, 'other', None)\n"
        "cpu = _Cpu()\n"
        "def jcc_sites(image, base):\n"
        "    sites = []; va = base\n"
        "    while va < base + image.size:\n"
        "        length, kind, cond = image.fetch(va)\n"
        "        if kind == 'jcc': sites.append((va, cond))\n"
        "        va += length\n"
        "    return sites\n"
    )

_sib = types.ModuleType("tracker_lookup_watermark_115")
exec(_sib_src(), _sib.__dict__)
sys.modules["tracker_lookup_watermark_115"] = _sib
_spec = importlib.util.spec_from_file_location(TOOL, _path)
m = importlib.util.module_from_spec(_spec); _spec.loader.exec_module(m)

def _load_copy():
    td = tempfile.TemporaryDirectory()
    root = pathlib.Path(td.name)
    (root / (TOOL + ".py")).write_bytes(_path.read_bytes())
    (root / "tracker_lookup_watermark_115.py").write_text(_sib_src())
    saved_path = list(sys.path)
    saved_mod = sys.modules.pop("tracker_lookup_watermark_115", None)
    try:
        spec = importlib.util.spec_from_file_location("tracker_copy", root / (TOOL + ".py"))
        mod = importlib.util.module_from_spec(spec); spec.loader.exec_module(mod)
        leaked = str(root) in sys.path
        suite = unittest.TestLoader().loadTestsFromTestCase(mod.VexIsNotJcc)
        ok = unittest.TextTestRunner(stream=io.StringIO()).run(suite).wasSuccessful()
        return leaked, ok
    finally:
        sys.path[:] = saved_path
        sys.modules.pop("tracker_lookup_watermark_115", None)
        if saved_mod is not None:
            sys.modules["tracker_lookup_watermark_115"] = saved_mod
        td.cleanup()

class T(unittest.TestCase):
    def test_import_does_not_leak_sys_path(self):
        leaked, ok = _load_copy()
        self.assertTrue(ok)
        self.assertFalse(leaked)
    def test_control(self):
        leaked, ok = _load_copy()
        self.assertTrue(ok)

if __name__ == "__main__":
    unittest.main()
