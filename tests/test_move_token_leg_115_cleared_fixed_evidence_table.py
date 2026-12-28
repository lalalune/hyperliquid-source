import importlib.util, os, pathlib, unittest
TOOL = "move_token_leg_115"
_here = pathlib.Path(__file__).resolve().parent
_path = pathlib.Path(__file__).resolve().parents[1] / "tools" / (TOOL + ".py")
# Stub the sibling modules the tool imports (artifacts etc.).
import struct, sys, types
_art = types.ModuleType("artifacts")
_art.ROOT = pathlib.Path("/tmp")
_art.check = lambda *a: None
_art.manifest_item = lambda *a: {}
sys.modules.setdefault("artifacts", _art)
_fde = types.ModuleType("fde_extents")
_fde.fde_extents = lambda data: (None, [], None)
sys.modules.setdefault("fde_extents", _fde)
_CALLS = {0x55812c0: 0x54df920, 0x5581350: 0x54df920,
          0x5581c1c: 0x5580d10, 0x5583117: 0x55817e0,
          0x54dff4b: 0x3bfa910, 0x54dff78: 0x4472ea0,
          0x54e00bf: 0x54e0ec0, 0x54e014a: 0x54e0ec0,
          0x54dfecd: 0x5630000}
_REFS = {0x54dfb79: 0x64e7160, 0x54dfbf1: 0x64e5078,
         0x54dfc26: 0x64e64a0, 0x54dfead: 0x64e5078,
         0x54dff0f: 0x64e5af8, 0x54e007d: 0x64e7170,
         0x54e0114: 0x64e7170, 0x54e0238: 0x64e4ea8,
         0x54e022b: 0x648ba50, 0x54e02f0: 0x648b990,
         0x54e0317: 0x64a9900}
_LOCS = {0x648b990: ("l1/src/dex_registry/clearinghouses.rs", 11, 29),
         0x648ba50: ("l1/src/qtys/impl_ntl.rs", 70, 1),
         0x64a9900: ("l1/src/qtys/mod.rs", 847, 1)}
_PTRS = {0x648b990: 0x1000, 0x648ba50: 0x2000, 0x64a9900: 0x3000}
_FRAME = {0x54dfc36: 0x54df920, 0x54e012d: 0x54df920,
          0x5580d7e: 0x5580d10, 0x5581bfe: 0x55817e0,
          0x558310a: 0x5582180}
def _read_va(data, va, n):
    if n == 5 and va in _CALLS:
        return b"\xe8" + struct.pack("<i", _CALLS[va] - va - 5)
    if n == 16 and va - 8 in _LOCS:
        path, line, col = _LOCS[va - 8]
        return struct.pack("<QII", len(path), line, col)
    for key, ptr in _PTRS.items():
        if va == ptr:
            return _LOCS[key][0].encode()[:n]
    return b"\x00" * n
_fr = types.ModuleType("freeze_snapshot_115")
_fr.RELATIVE = "rel"
_fr.TARGET = pathlib.Path("/tmp/x")
_fr.direct_calls = lambda data, va: [1, 2]
_fr.fixed = lambda data, va, expect: None
_fr.frame = lambda fdes, va: _FRAME[va]
_fr.read_va = _read_va
_fr.relative_relocations = lambda data: {
    0x64e5078: 0x446bdd0, 0x64e7170: 0x447db40, 0x64e5af8: 0x3bf4b00,
    0x64e7160: 0x4479470, 0x64e64a0: 0x3bf4fa0, 0x64e4ea8: 0x4524e40,
    **_PTRS}
_fr.rip_target = lambda data, va, prefix, length: _REFS[va]
sys.modules.setdefault("freeze_snapshot_115", _fr)
_spec = importlib.util.spec_from_file_location(TOOL, _path)
m = importlib.util.module_from_spec(_spec); _spec.loader.exec_module(m)

class T(unittest.TestCase):
    def test_cleared_fixed_table(self):
        saved = dict(m.FIXED)
        m.FIXED.clear()
        try:
            with self.assertRaises(ValueError):
                m.bind(b"\x00" * 8, [])
        finally:
            m.FIXED.update(saved)

    def test_well_formed_control(self):
        result = m.bind(b"\x00" * 8, [])
        self.assertEqual(result["leg_0x54df920"]["direct_calls"], 2)
        self.assertFalse(result["gates_changed"])
