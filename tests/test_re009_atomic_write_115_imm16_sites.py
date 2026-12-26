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
import types as _types  # noqa: E402
import re009_atomic_write_115 as target  # noqa: E402

class FakeImage:
    def __init__(self, code):
        self.data = bytes(code) + b"\x90" * 16

class ImmSitesTests(unittest.TestCase):
    def test_c7_immediate_offset(self):
        # (encoding, modrm offset, wide16, rex, immediate low-byte offset)
        for text, modrm, wide16, rex, off in (
            ("66c7c13412", 2, True, 0, 3),
            ("6648c7c178563412", 3, True, 0x48, 4),
            ("c7c178563412", 1, False, 0, 2),
        ):
            code = bytes.fromhex(text)
            insn = _types.SimpleNamespace(key=0xc7, modrm=modrm, va=0x1000, off=0,
                                          size=len(code), wide16=wide16, rex=rex)
            target.body_insns = lambda image, start, insn=insn: (None, None, [insn])
            self.assertEqual(target.imm_sites(FakeImage(code), 0x1000), [(0x1000, off)], text)

if __name__ == "__main__":
    unittest.main()
