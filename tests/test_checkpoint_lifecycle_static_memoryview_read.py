import pathlib, sys, types, unittest
ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
for _n in ("elf_index", "fde_extents", "node115_prior_corpus"):
    _m = types.ModuleType(_n)
    _m.sections = lambda *a: []
    _m.unwind_index = lambda *a: []
    _m.eh_frame_records = lambda *a: []
    _m.uleb = lambda *a: (0, 0)
    sys.modules.setdefault(_n, _m)
_cap = types.ModuleType("capstone"); _cap.__version__ = "5.0.7"
_x = types.ModuleType("capstone.x86_const")
_x.X86_OP_IMM = _x.X86_OP_MEM = _x.X86_REG_RIP = 0
_cap.x86_const = _x
sys.modules.setdefault("capstone", _cap); sys.modules.setdefault("capstone.x86_const", _x)
_art = types.ModuleType("artifacts"); _art.ROOT = pathlib.Path("/tmp")
sys.modules.setdefault("artifacts", _art)
_elf = types.ModuleType("elf_index")
_elf.sections = lambda data: [dict(type=1, address=0x1000, size=len(bytes(data)), offset=0)]
sys.modules["elf_index"] = _elf
_fde = types.ModuleType("fde_extents"); _fde.fde_extents = lambda data: (None, [], None)
sys.modules["fde_extents"] = _fde
_fm = types.ModuleType("foundation_millis"); _fm.decode_export = lambda *a: None
sys.modules["foundation_millis"] = _fm
import checkpoint_lifecycle_static as mod  # noqa: E402
class T(unittest.TestCase):
    def test_cast_memoryview_reads_bytes(self):
        data = bytes(range(64))
        for spelling in (data, bytearray(data), memoryview(data),
                         memoryview(data).cast("H"), memoryview(data).cast("I")):
            _, read = mod.mapping(spelling)
            self.assertEqual(read(0x1000, 4), (0, data[:4]))
            self.assertEqual(read(0x1010, 3), (16, data[16:19]))
if __name__ == "__main__":
    unittest.main()
