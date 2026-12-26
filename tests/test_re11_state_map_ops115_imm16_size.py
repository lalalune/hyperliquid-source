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
import re11_state_map_ops115 as target  # noqa: E402

class ImmSizeTests(unittest.TestCase):
    def test_imm16_forms(self):
        # (form as al.decode returns it, immediate width)
        for text, form, size in (
            ("6681c13412", {"op": 0x81, "rex": 0, "size": 16, "imm": 0x1234, "len": 5, "bytes": bytes.fromhex("6681c13412")}, 2),
            ("66c7c13412", {"op": 0xc7, "rex": 0, "size": 16, "imm": 0x1234, "len": 5, "bytes": bytes.fromhex("66c7c13412")}, 2),
            ("66b83412", {"op": 0xb8, "rex": 0, "size": 16, "imm": 0x1234, "len": 4, "bytes": bytes.fromhex("66b83412")}, 2),
            ("663d3412", {"op": 0x3d, "rex": 0, "size": 16, "imm": 0x1234, "len": 4, "bytes": bytes.fromhex("663d3412")}, 2),
            ("664881c178563412", {"op": 0x81, "rex": 0x48, "size": 64, "imm": 0x12345678, "len": 8, "bytes": bytes.fromhex("664881c178563412")}, 4),
            ("81c178563412", {"op": 0x81, "rex": 0, "size": 32, "imm": 0x12345678, "len": 6, "bytes": bytes.fromhex("81c178563412")}, 4),
            ("6648b88877665544332211", {"op": 0xb8, "rex": 0x48, "size": 64, "imm": 0x1122334455667788, "len": 11, "bytes": bytes.fromhex("6648b88877665544332211")}, 8),
            ("6683c1ff", {"op": 0x83, "rex": 0, "size": 16, "imm": -1, "len": 4, "bytes": bytes.fromhex("6683c1ff")}, 1),
        ):
            self.assertEqual(target.imm_size(form), size, text)
            # len - size must land on the immediate low byte
            self.assertEqual(form["bytes"][form["len"] - size], form["imm"] & 0xff, text)

if __name__ == "__main__":
    unittest.main()
