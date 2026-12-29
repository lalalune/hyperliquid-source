import importlib.util, pathlib, struct, sys, types, unittest
TOOL = "step_l1_hash_115"
_path = pathlib.Path(__file__).resolve().parents[1] / "tools" / (TOOL + ".py")
_art = types.ModuleType("artifacts")
_art.ROOT = pathlib.Path("/nonexistent"); _art.check = lambda *a: None
_art.manifest_item = lambda *a: {}
sys.modules["artifacts"] = _art
_fe = types.ModuleType("fde_extents"); _fe.fde_extents = lambda data: (None, [], None)
sys.modules["fde_extents"] = _fe
BASE, START, TARGET = 0x1000, 0x1000, 0x2000
_fs = types.ModuleType("freeze_snapshot_115")
_fs.direct_calls = lambda *a: []; _fs.fixed = lambda *a: None
_fs.frame = lambda fdes, va: START if START <= va < START + 0x100 else (_ for _ in ()).throw(ValueError("outside"))
_fs.read_va = lambda *a: b""; _fs.relative_relocations = lambda data: {}
_fs.rip_target = lambda *a: 0
_fs.text = lambda data: (BASE, data)
sys.modules["freeze_snapshot_115"] = _fs
_spec = importlib.util.spec_from_file_location(TOOL, _path)
m = importlib.util.module_from_spec(_spec); _spec.loader.exec_module(m)

def image(*insns):
    code = bytearray(0x100)
    vas = []
    for i, (rex, opcode, modrm) in enumerate(insns):
        off = i * 16; va = BASE + off; vas.append(va)
        code[off:off + 3] = bytes([rex, opcode, modrm])
        struct.pack_into("<i", code, off + 3, TARGET - (va + 7))
    return bytes(code), vas

class T(unittest.TestCase):
    def test_defect(self):
        # rip_loads is documented as lea/mov loads of the target, but
        # only lea (8d) with REX 48/4c was scanned: a mov load
        # (48 8b 05) and the ignored-B REX spellings (49/4d) of the
        # same RIP-relative load were silently missed, so a function
        # whose only evidence load is a mov reported no loads.
        data, vas = image((0x48, 0x8B, 0x05), (0x49, 0x8D, 0x0D),
                          (0x4D, 0x8B, 0x15), (0x4C, 0x8D, 0x1D))
        self.assertEqual(m.rip_loads(data, [], START, TARGET), vas)
    def test_control(self):
        # Plain lea loads are found in both versions; a load of a
        # different target and a non-load opcode stay excluded.
        data, vas = image((0x48, 0x8D, 0x05), (0x4C, 0x8D, 0x0D))
        self.assertEqual(m.rip_loads(data, [], START, TARGET), vas)
        self.assertEqual(m.rip_loads(data, [], START, TARGET + 8), [])
if __name__ == "__main__":
    unittest.main()
