import importlib.util, os, pathlib, unittest
TOOL = "test_hash_signature_record_115_vex_jcc"
_here = pathlib.Path(__file__).resolve().parent
_path = pathlib.Path(__file__).resolve().parents[1] / "tools" / (TOOL + ".py")
import sys, types
def _stub_decode(data, off, va):
    b = data[off:off + 6]
    if b[:1] == b"\xc4":
        return types.SimpleNamespace(length=5, site=None)
    if b[:2] == b"\x0f\x84":
        return types.SimpleNamespace(length=6, site=6)
    if b[:2] == b"\x0f\x85":
        return types.SimpleNamespace(length=6, site=3)
    if b[:2] == b"\x0f\x8f":
        return types.SimpleNamespace(length=6, site=9)
    if b[:1] == b"\x74":
        return types.SimpleNamespace(length=2, site=0)
    if b[:2] in (b"\x0f\x94", b"\x0f\xb6"):
        return types.SimpleNamespace(length=3, site=None)
    return types.SimpleNamespace(length=1, site=None)
def _stub_jcc(img, base):
    out, va = [], base
    while va < base + img.size:
        ins = img.fetch(va)
        if ins.site is not None:
            out.append((va, ins.site))
        va += ins.length
    return out
_sib = types.ModuleType("hash_signature_record_115")
_sib.cpu = types.SimpleNamespace(decode=_stub_decode)
_sib.jcc_sites = _stub_jcc
sys.modules["hash_signature_record_115"] = _sib
_spec = importlib.util.spec_from_file_location(TOOL, _path)
m = importlib.util.module_from_spec(_spec); _spec.loader.exec_module(m)

import io
def _suite_ok():
    suite = unittest.TestLoader().loadTestsFromTestCase(m.VexIsNotJcc)
    return unittest.TextTestRunner(stream=io.StringIO()).run(suite).wasSuccessful()

class T(unittest.TestCase):
    def test_rebound_jcc_and_cpu_helpers(self):
        orig_jcc, orig_decode = _sib.jcc_sites, _sib.cpu.decode
        _sib.jcc_sites = lambda img, base: []
        _sib.cpu.decode = lambda data, off, va: types.SimpleNamespace(length=1, site=None)
        try:
            self.assertTrue(_suite_ok())
        finally:
            _sib.jcc_sites, _sib.cpu.decode = orig_jcc, orig_decode

    def test_control(self):
        self.assertTrue(_suite_ok())

if __name__ == "__main__":
    unittest.main()
