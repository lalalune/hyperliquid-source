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
import decimal_scaled_u64 as target  # noqa: E402

class Imm16LengthTests(unittest.TestCase):
    def test_lengths(self):
        for text, length in (
            ("6681c13412", 5), ("664881c178563412", 8), ("6648c7c178563412", 8),
            ("66480578563412", 7), ("6648f7c978563412", 8), ("664869c178563412", 8),
            ("66c7c13412", 5), ("67a100200000", 6), ("67a300200000", 6),
            ("a10020000000000000", 9), ("81c178563412", 6),
        ):
            code = bytes.fromhex(text) + b"\x90" * 16
            self.assertEqual(target.decode(code, 0, 0).size, length, text)

if __name__ == "__main__":
    unittest.main()
