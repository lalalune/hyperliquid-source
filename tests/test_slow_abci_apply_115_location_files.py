import importlib.util, pathlib, sys, types, unittest
TOOL = "slow_abci_apply_115"
_path = pathlib.Path(__file__).resolve().parents[1] / "tools" / (TOOL + ".py")
_art = types.ModuleType("artifacts")
_art.ROOT = pathlib.Path("/nonexistent"); _art.check = lambda *a: None
_art.manifest_item = lambda *a: {}
sys.modules["artifacts"] = _art
_fe = types.ModuleType("fde_extents"); _fe.fde_extents = lambda data: (None, [], None)
sys.modules["fde_extents"] = _fe
_fs = types.ModuleType("freeze_snapshot_115")
_fs.direct_calls = lambda *a: [0x5a34e49]; _fs.fixed = lambda *a: None
_fs.read_va = lambda data, va, n: m.NAME[1][:n]
_fs.relative_relocations = lambda data: {}
_fs.text = lambda data: (0, b"")
sys.modules["freeze_snapshot_115"] = _fs
_spec = importlib.util.spec_from_file_location(TOOL, _path)
m = importlib.util.module_from_spec(_spec); _spec.loader.exec_module(m)

MOD = "z_vendor/rayon/src/iter/collect/mod.rs"
CONSUMER = "z_vendor/rayon/src/iter/collect/consumer.rs"
def bind_with(paths):
    targets = dict(m.CALLS); targets.update(m.JUMPS)
    m.rel32 = lambda data, va, opcode: targets[va]
    m.lea_rip = lambda data, va: dict(m.LEAS)[va]
    m.extent = lambda fdes, va: (m.DRIVER, m.DRIVER + 0x1000)
    m.location = lambda data, rel, va: (paths[va], 1, 1)
    m.slot_calls_in = lambda data, fdes, start: []
    m.census = lambda data, fdes, starts: {}
    return m.bind(b"x", [])

class T(unittest.TestCase):
    def test_defect(self):
        # The collect Location pointing at consumer.rs and the
        # consumer Location pointing at mod.rs is a changed binding,
        # even though both paths are collect files.
        swapped = {m.LOC_COLLECT: CONSUMER, m.LOC_CONSUMER: MOD,
                   m.LOC_TOO_MANY: CONSUMER}
        with self.assertRaises(ValueError):
            bind_with(swapped)
    def test_control(self):
        # The pinned per-slot files pass in both versions.
        pinned = {m.LOC_COLLECT: MOD, m.LOC_CONSUMER: CONSUMER,
                  m.LOC_TOO_MANY: CONSUMER}
        result = bind_with(pinned)
        self.assertEqual(result["locations"][hex(m.LOC_COLLECT)],
                         MOD + ":1:1")
if __name__ == "__main__":
    unittest.main()
