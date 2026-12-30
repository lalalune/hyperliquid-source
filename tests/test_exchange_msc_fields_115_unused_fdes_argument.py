import importlib.util, os, pathlib, unittest
TOOL = "exchange_msc_fields_115"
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
_s.read_va = lambda *a: b''
_s.fixed = lambda *a: None
_s.rip_target = lambda *a: 0
_s.relative_relocations = lambda *a: {}
_s.direct_calls = lambda *a: []
sys.modules["freeze_snapshot_115"] = _s

_spec = importlib.util.spec_from_file_location(TOOL, _path)
m = importlib.util.module_from_spec(_spec); _spec.loader.exec_module(m)

import struct
_names = ["uta", "mou", "sgd", "sog", "tde", "tce", "i", "mtpt", "pmc", "sre", "vpv", "aci"]
_name_bytes = {f[5]: n.encode() for f, n in zip(m.FIELDS, _names)}
_rip = {(va, prefix, n): t for va, prefix, n, t in m.REFERENCES}
_rip.update({(f[4], b"\x48\x8d\x05", 7): f[5] for f in m.FIELDS})
def _read_va(data, va, n):
    if va == m.EXPECTING_RECORD + 8:
        return struct.pack("<Q", len(m.EXPECTING_STR[1]))
    if va == m.EXPECTING_STR[0]:
        return m.EXPECTING_STR[1]
    for f in m.FIELDS:
        if va == m.JUMP_TABLE + 4 * f[0]:
            return struct.pack("<i", f[1] - m.JUMP_TABLE)
    if m.JUMP_TABLE <= va < m.JUMP_TABLE + 4 * 14:
        return struct.pack("<i", 0)
    return _name_bytes[va]
m.fixed = lambda *a: None
m.read_va = _read_va
m.rip_target = lambda data, va, prefix, n: _rip[(va, prefix, n)]
m.relative_relocations = lambda data: {m.EXPECTING_RECORD: m.EXPECTING_STR[0],
                                       m.IDENT_SLOT: 0x1234}
m.direct_calls = lambda data, t: []
class T(unittest.TestCase):
    def test_a_control(self):
        result = m.bind(b"x", [{"start": m.MSC_DESER, "end": m.MSC_DESER + 0x1000}])
        self.assertEqual([f["name"] for f in result["fields"]], _names)
    def test_z_torn_fdes(self):
        with self.assertRaises(ValueError):
            m.bind(b"x", [{"start": "x", "end": 1}])
if __name__ == "__main__":
    unittest.main()
