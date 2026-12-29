import importlib.util, os, pathlib, unittest
TOOL = "test_order_gate_checks_115_rexw_status"
_here = pathlib.Path(__file__).resolve().parent
_path = pathlib.Path(__file__).resolve().parents[1] / "tools" / (TOOL + ".py")

import sys, types
def _stub_decode(data, off, va):
    b = data[off:]
    if b[:2] == b"\x66\x48" and 0xB8 <= b[2] <= 0xBF:
        return 11, None
    if b[:1] == b"\x66" and 0xB8 <= b[1] <= 0xBF:
        return 4, int.from_bytes(b[2:4], "little")
    if b[:2] == b"\x66\xc7":
        return 5, int.from_bytes(b[3:5], "little")
    if 0xB8 <= b[0] <= 0xBF:
        return 5, None
    return 1, None
_sib = types.ModuleType("order_gate_checks_115")
_sib.cpu = types.SimpleNamespace(decode=_stub_decode)
_sib.START = {"resolve": 0x1000}
def _stub_movw(img, name):
    out, va = [], _sib.START[name]
    while va < 0x1000 + img.size:
        length, value = img.fetch(va)
        if value is not None:
            out.append((va, value))
        va += length
    return out
_sib.movw_status_constants = _stub_movw
sys.modules["order_gate_checks_115"] = _sib
_spec = importlib.util.spec_from_file_location(TOOL, _path)
m = importlib.util.module_from_spec(_spec); _spec.loader.exec_module(m)

import io
def _suite_ok():
    suite = unittest.TestLoader().loadTestsFromTestCase(m.RexWStatusConstants)
    return unittest.TextTestRunner(stream=io.StringIO()).run(suite).wasSuccessful()

class T(unittest.TestCase):
    def test_rebound_movw_and_cpu_helpers(self):
        orig_movw, orig_decode = _sib.movw_status_constants, _sib.cpu.decode
        _sib.movw_status_constants = lambda img, name: []
        _sib.cpu.decode = lambda data, off, va: (1, None)
        try:
            self.assertTrue(_suite_ok())
        finally:
            _sib.movw_status_constants, _sib.cpu.decode = orig_movw, orig_decode

    def test_control(self):
        self.assertTrue(_suite_ok())

if __name__ == "__main__":
    unittest.main()
