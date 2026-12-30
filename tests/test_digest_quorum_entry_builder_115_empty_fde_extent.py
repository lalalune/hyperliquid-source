import importlib.util, os, pathlib, unittest
TOOL = "digest_quorum_entry_builder_115"
_here = pathlib.Path(__file__).resolve().parent
_path = pathlib.Path(__file__).resolve().parents[1] / "tools" / (TOOL + ".py")

import sys, types
_s = types.ModuleType("artifacts")
_s.ROOT = pathlib.Path('/tmp')
_s.check = lambda *a: None
_s.manifest_item = lambda *a: {}
sys.modules["artifacts"] = _s
_s = types.ModuleType("fde_extents")
_s.fde_extents = lambda data: (None, [], None)
sys.modules["fde_extents"] = _s
_s = types.ModuleType("freeze_snapshot_115")
_s.RELATIVE = 'x'
_s.SHA256 = '0'*64
_s.TARGET = pathlib.Path('/tmp/x')
_s.direct_calls = lambda *a: []
_s.fixed = lambda *a: None
_s.frame = lambda *a: 0
_s.read_va = lambda *a: b''
_s.relative_relocations = lambda *a: {}
sys.modules["freeze_snapshot_115"] = _s

_spec = importlib.util.spec_from_file_location(TOOL, _path)
m = importlib.util.module_from_spec(_spec); _spec.loader.exec_module(m)

import struct
_slots = dict(m.SLOT_CALLS)
m.fixed = lambda *a: None
m.read_va = lambda data, site, n: b"\xff\x15" + struct.pack("<i", _slots[site] - (site + 6))
m.relative_relocations = lambda data: {m.DELAY_SLOT: m.DELAY_FN}
m.direct_calls = lambda data, t: ([0x5151abb, 0x57d4078] if t == m.BUILDER
                                  else [0x5afa72f, 0x5afacce])
m.frame = lambda fdes, va: m.EXTRACT if va == 0x5151abb else m.INSERT
class T(unittest.TestCase):
    def test_a_control(self):
        result = m.bind(b"x", [{"start": 0x1000, "end": 0x2000}])
        self.assertEqual(result["builder"]["fn"], hex(m.BUILDER))
    def test_z_empty_extent(self):
        with self.assertRaises(ValueError):
            m.bind(b"x", [{"start": 0x1000, "end": 0x1000}])
if __name__ == "__main__":
    unittest.main()
