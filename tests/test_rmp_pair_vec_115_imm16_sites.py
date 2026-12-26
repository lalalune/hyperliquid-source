import pathlib, sys, types, unittest
ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
class _Stub(types.ModuleType):
    def __getattr__(self, name):
        return lambda *a, **k: []
for _n in ("elf_index", "fde_extents", "re11_access_list115"):
    sys.modules.setdefault(_n, _Stub(_n))
_al = sys.modules["re11_access_list115"]
_al.ToolError = type("ToolError", (Exception,), {})
_al.STACK_TOP, _al.FS_BASE, _al.M64 = 0x100000, 0, (1 << 64) - 1
_al.Machine, _al.Boundary, _al.Stream = object, type("Boundary", (Exception,), {}), object
import rmp_pair_vec_115 as target  # noqa: E402

class FakeImage:
    def __init__(self, code, base=0x1000):
        self.base, self.buf = base, bytes(code) + b"\x90" * 16
    def code(self, va, n):
        return self.buf[va - self.base:va - self.base + n]

class ImmSitesTests(unittest.TestCase):
    def test_imm16_low_byte(self):
        for text in ("6681c13412", "66c7c13412", "66b83412"):
            code = bytes.fromhex(text)
            sites = target.imm_sites(FakeImage(code), {0x1000: 0x1000 + len(code)}, 0x1000)
            self.assertIn((0x1000, "imm16@0x1000", 0x1000 + len(code) - 2, 0x01), sites, text)
        code = bytes.fromhex("81c178563412")
        sites = target.imm_sites(FakeImage(code), {0x1000: 0x1006}, 0x1000)
        self.assertIn((0x1000, "imm32@0x1000", 0x1002, 0x01), sites)

if __name__ == "__main__":
    unittest.main()
