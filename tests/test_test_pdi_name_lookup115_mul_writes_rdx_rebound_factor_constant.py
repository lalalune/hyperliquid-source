import importlib.util, os, pathlib, unittest
TOOL = "test_pdi_name_lookup115_mul_writes_rdx"
_here = pathlib.Path(__file__).resolve().parent
_path = pathlib.Path(__file__).resolve().parents[1] / "tools" / (TOOL + ".py")

import sys, types
_M64 = (1 << 64) - 1
class _Fixture:
    def __init__(self, a, factor_bytes, b, suffix_len_override=0):
        self.factor = int.from_bytes(factor_bytes, "little")
        self.suffix = suffix_len_override
def _run_body(code, fixture, ctx):
    out, rax, rdx, cf, i = bytearray(b"\xaa" * 32), 0, fixture.suffix, 0, 0
    while i < len(code):
        if code[i:i + 3] == bytes.fromhex("488b06"):
            rax = fixture.factor; i += 3
        elif code[i] == 0xb8:
            rax = int.from_bytes(code[i + 1:i + 5], "little"); i += 5
        elif code[i:i + 3] == bytes.fromhex("48f726"):
            prod = rax * fixture.factor
            rax, rdx = prod & _M64, (prod >> 64) & _M64
            cf = 1 if rdx else 0; i += 3
        elif code[i:i + 3] == bytes.fromhex("488907"):
            out[0:8] = rax.to_bytes(8, "little"); i += 3
        elif code[i:i + 4] == bytes.fromhex("48895708"):
            out[8:16] = rdx.to_bytes(8, "little"); i += 4
        elif code[i:i + 2] == bytes.fromhex("0f82"):
            rel = int.from_bytes(code[i + 2:i + 6], "little", signed=True); i += 6
            if cf:
                i += rel
        elif code[i] == 0xc3:
            break
        else:
            raise ValueError(code[i:i + 3].hex())
    return {"out": bytes(out)}
_sib = types.ModuleType("pdi_name_lookup115")
_sib.BODY_START, _sib.M64, _sib.Fixture = 0x1000, _M64, _Fixture
_sib.decode_body = lambda code, start, end: bytes(code)
_sib.run_body = _run_body
sys.modules["pdi_name_lookup115"] = _sib
_spec = importlib.util.spec_from_file_location(TOOL, _path)
m = importlib.util.module_from_spec(_spec); _spec.loader.exec_module(m)

import io
def _suite_ok():
    suite = unittest.TestLoader().loadTestsFromTestCase(m.MulHighHalf)
    return unittest.TextTestRunner(stream=io.StringIO()).run(suite).wasSuccessful()

class T(unittest.TestCase):
    def test_rebound_factor_constant(self):
        orig = m.FACTOR
        m.FACTOR = 0
        try:
            self.assertTrue(_suite_ok())
        finally:
            m.FACTOR = orig
    def test_control(self):
        self.assertTrue(_suite_ok())

if __name__ == "__main__":
    unittest.main()
