import importlib.util, os, pathlib, unittest
TOOL = "digest_quorum_vote_insert_115"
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
_s.SHA256 = '0'*64
_s.fixed = lambda *a: None
_s.render = lambda r: b''
_s.rip_target = lambda *a: 0
_s.text = lambda *a: (0, b'')
sys.modules["freeze_snapshot_115"] = _s

_spec = importlib.util.spec_from_file_location(TOOL, _path)
m = importlib.util.module_from_spec(_spec); _spec.loader.exec_module(m)

_rip = {va: t for va, t in m.CALLS}
_rip.update({va: s for va, s in m.SLOT_CALLS})
m.fixed = lambda *a: None
m.rip_target = lambda data, va, prefix, n: _rip[va]
m.relocations = lambda data: dict(m.SLOTS)
_sites = {m.HANDLER_A: [0x550ed20, 0x55fa523], m.HANDLER_B: [0x54f86b0, 0x55fb5f3],
          m.HANDLER2_A: [0x5549090, 0x55fa7bc], m.HANDLER2_B: [0x5524ba0, 0x55fb88c],
          m.UPDATE: [0x58626e3, 0x58628f3], m.UPDATE2: [0x5869583, 0x5869793],
          m.VOTE_INSERT: [0x5afab8f]}
m.call_sites = lambda data, wanted: {t: list(_sites[t]) for t in wanted}
def _fdes():
    recs = [{"start": fn, "end": fn + 0x100000} for fn in
            (m.HANDLER_A, m.HANDLER_B, m.HANDLER2_A, m.HANDLER2_B,
             m.UPDATE, m.UPDATE2, m.VOTE_INSERT)]
    for sites in _sites.values():
        for site in sites:
            recs.append({"start": site - 0x100, "end": site + 0x100})
    return recs
class T(unittest.TestCase):
    def test_a_control(self):
        result = m.bind(b"x", _fdes())
        self.assertEqual(result["census"]["vote_insert"]["direct_calls"], ["0x5afab8f"])
    def test_z_duplicate_start(self):
        fdes = [{"start": m.HANDLER_A, "end": m.HANDLER_A}] + _fdes()
        with self.assertRaises(ValueError):
            m.bind(b"x", fdes)
if __name__ == "__main__":
    unittest.main()
