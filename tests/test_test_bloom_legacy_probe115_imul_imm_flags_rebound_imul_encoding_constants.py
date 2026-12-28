import importlib.util, os, pathlib, unittest
import sys, types
TOOL = "test_bloom_legacy_probe115_imul_imm_flags"
_here = pathlib.Path(__file__).resolve().parent
_path = pathlib.Path(__file__).resolve().parents[1] / "tools" / (TOOL + ".py")
_stub = types.ModuleType("bloom_legacy_probe115")
_stub.M64 = (1 << 64) - 1
class _Machine:
    def __init__(self, image):
        self.image = image; self.regs = [0, 0]; self.cf = False; self.of = False
    def step(self, va):
        code = self.image.code(va, 10)
        if code[0] == 0x48:
            width = 64; imm = int.from_bytes(code[3:7], "little", signed=True)
        else:
            width = 32; imm = int.from_bytes(code[2:6], "little", signed=True)
        src = self.regs[1] & ((1 << width) - 1)
        if src >> (width - 1):
            src -= 1 << width
        prod = src * imm
        self.cf = self.of = not (-(1 << (width - 1)) <= prod < (1 << (width - 1)))
        self.regs[0] = prod & ((1 << width) - 1)
_stub.Machine = _Machine
sys.modules["bloom_legacy_probe115"] = _stub
_spec = importlib.util.spec_from_file_location(TOOL, _path)
m = importlib.util.module_from_spec(_spec); _spec.loader.exec_module(m)

class T(unittest.TestCase):
    def test_rebound_imul_encoding_constant_changes_instruction(self):
        orig = m.IMUL64_BY_2; m.IMUL64_BY_2 = m.IMUL64_BY_M1
        try:
            case = m.ImulImmediateFlags("test_truncated_product_sets_cf_and_of")
            case.test_truncated_product_sets_cf_and_of()
        finally:
            m.IMUL64_BY_2 = orig
    def test_well_formed_control(self):
        case = m.ImulImmediateFlags("test_truncated_product_sets_cf_and_of")
        case.test_truncated_product_sets_cf_and_of()
        case2 = m.ImulImmediateFlags("test_exact_product_clears_stale_cf")
        case2.test_exact_product_clears_stale_cf()
if __name__ == "__main__":
    unittest.main()
