import importlib.util, os, pathlib, unittest
TOOL = "test_re015_spot_mark_codec_115_lea_register_ud"
_here = pathlib.Path(__file__).resolve().parent
_path = pathlib.Path(__file__).resolve().parents[1] / "tools" / (TOOL + ".py")

import sys, types
from types import SimpleNamespace
class Reject(Exception): pass
_TABLE = {
 "488d4708": SimpleNamespace(op="lea", size=8, reg=0, length=4, rm=("mem", 7, None, 1, 8, False)),
 "488d0510000000": SimpleNamespace(op="lea", size=8, reg=0, length=7, rm=("mem", None, None, 1, 0x1000 + 7 + 0x10, True)),
 "4889c1": SimpleNamespace(op="mov", size=8, reg=0, length=3, rm=("reg", 1)),
 "4801c1": SimpleNamespace(op="add", size=8, reg=0, length=3, rm=("reg", 1)),
}
def _parse(data):
    i = 0
    if data[i] == 0x66: i += 1
    if 0x40 <= data[i] <= 0x4f: i += 1
    return data[i], data[i+1]
def _correct(img, va):
    data = img.read(va, 16); op, modrm = _parse(data)
    if op == 0x8d and modrm >> 6 == 3: raise Reject("lea mod3")
    for k, v in _TABLE.items():
        if data[:len(k)//2].hex() == k: return v
    raise Reject("unknown")
def _mutant(img, va):
    data = img.read(va, 16); op, modrm = _parse(data)
    if op == 0x8d and modrm >> 6 == 3:
        if any(data[:len(k)//2].hex() == k for k in ("8dc0", "488dc1", "668dc8", "4d8dff")):
            raise Reject("lea mod3")
        return SimpleNamespace(op="lea", size=8, reg=0, length=2, rm=("reg", modrm & 7))
    return _correct(img, va)
_sib = types.ModuleType("re015_spot_mark_codec_115")
_sib.Reject = Reject; _sib.decode = _correct
sys.modules["re015_spot_mark_codec_115"] = _sib

_spec = importlib.util.spec_from_file_location(TOOL, _path)
m = importlib.util.module_from_spec(_spec); _spec.loader.exec_module(m)

import io
def _suite_ok(replacement):
    saved = getattr(_sib, "decode")
    setattr(_sib, "decode", replacement)
    try:
        suite = unittest.TestLoader().loadTestsFromTestCase(m.LeaRegisterForm)
        return unittest.TextTestRunner(stream=io.StringIO()).run(suite).wasSuccessful()
    finally:
        setattr(_sib, "decode", saved)

class T(unittest.TestCase):
    def test_defect_mutant_is_caught(self):
        self.assertFalse(_suite_ok(_mutant))

    def test_control_correct_passes(self):
        self.assertTrue(_suite_ok(_correct))

if __name__ == "__main__":
    unittest.main()
