import importlib.util, os, pathlib, unittest
import sys, types
TOOL = "test_dex_kind_state_codec_115_rexw_over_66"
_here = pathlib.Path(__file__).resolve().parent
_path = pathlib.Path(__file__).resolve().parents[1] / "tools" / (TOOL + ".py")
_stub = types.ModuleType("dex_kind_state_codec_115")
def _decode(img, va):
    data = img.read(va, 8)
    if data[:4] == bytes.fromhex("6648c7c0"):
        return types.SimpleNamespace(size=8, length=8, imm=int.from_bytes(data[4:8], "little"))
    return types.SimpleNamespace(size=2, length=5, imm=int.from_bytes(data[3:5], "little"))
_stub.decode = _decode
sys.modules["dex_kind_state_codec_115"] = _stub
_spec = importlib.util.spec_from_file_location(TOOL, _path)
m = importlib.util.module_from_spec(_spec); _spec.loader.exec_module(m)

class T(unittest.TestCase):
    def test_rebound_bufimg_double_swaps_buffer(self):
        class Evil:
            def __init__(self, data):
                self.data = bytes.fromhex("66c7c03412").ljust(16, b"\x90"); self.cache = {}
            def read(self, va, n): return self.data[:n]
        orig = m._BufImg; m._BufImg = Evil
        try:
            case = m.TestRexWOver66Priority("test_66_48_c7_reads_4byte_sign_extended_imm")
            case.test_66_48_c7_reads_4byte_sign_extended_imm()
        finally:
            m._BufImg = orig
    def test_well_formed_control(self):
        case = m.TestRexWOver66Priority("test_66_48_c7_reads_4byte_sign_extended_imm")
        case.test_66_48_c7_reads_4byte_sign_extended_imm()
        case2 = m.TestRexWOver66Priority("test_66_c7_without_rexw_still_reads_2byte_imm")
        case2.test_66_c7_without_rexw_still_reads_2byte_imm()
if __name__ == "__main__":
    unittest.main()
