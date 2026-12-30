import importlib.util, os, pathlib, unittest
TOOL = "test_re010_variant_payload_dispatch_115_c6_c7_group11"
_here = pathlib.Path(__file__).resolve().parent
_path = pathlib.Path(__file__).resolve().parents[1] / "tools" / (TOOL + ".py")

import sys, types
from types import SimpleNamespace
class Fault(Exception): pass
def _decode(img, va, hardcode_rm=False):
    data = img.read(va, 16); i = 0
    if 0x40 <= data[i] <= 0x4f: i += 1
    op, modrm = data[i], data[i+1]; ext = (modrm >> 3) & 7
    if ext: raise Fault("group11 ext")
    if op == 0xc6:
        return SimpleNamespace(op="mov", w=8, a=("r", 0 if hardcode_rm else modrm & 7), b=("i", data[i+2]))
    imm = int.from_bytes(data[i+2:i+6], "little")
    return SimpleNamespace(op="mov", w=32, a=("r", 0 if hardcode_rm else modrm & 7), b=("i", imm))
def _correct(img, va): return _decode(img, va, False)
def _mutant(img, va): return _decode(img, va, True)
_sib = types.ModuleType("re010_variant_payload_dispatch_115")
_sib.Fault = Fault; _sib.decode = _correct
sys.modules["re010_variant_payload_dispatch_115"] = _sib

_spec = importlib.util.spec_from_file_location(TOOL, _path)
m = importlib.util.module_from_spec(_spec); _spec.loader.exec_module(m)

import io
def _suite_ok(replacement):
    saved = getattr(_sib, "decode")
    setattr(_sib, "decode", replacement)
    try:
        suite = unittest.TestLoader().loadTestsFromTestCase(m.TestGroup11C6C7RegExt)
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
