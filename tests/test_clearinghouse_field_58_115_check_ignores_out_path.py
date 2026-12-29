import importlib.util, os, pathlib, sys, tempfile, types, unittest
TOOL = "clearinghouse_field_58_115"
_here = pathlib.Path(__file__).resolve().parent
_path = pathlib.Path(__file__).resolve().parents[1] / "tools" / (TOOL + ".py")
_artifacts = types.ModuleType("artifacts")
_artifacts.ROOT = pathlib.Path("/nonexistent-root")
_artifacts.check = lambda binary, identity: None
_artifacts.manifest_item = lambda root, relative: {"sha256": "0" * 64}
sys.modules["artifacts"] = _artifacts
_freeze = types.ModuleType("freeze_snapshot_115")
_freeze.read_va = lambda data, va, length: b""
_freeze.fixed = lambda data, va, expect: None
_freeze.rip_target = lambda data, va, prefix, length: 0
sys.modules["freeze_snapshot_115"] = _freeze
_spec = importlib.util.spec_from_file_location(TOOL, _path)
m = importlib.util.module_from_spec(_spec); _spec.loader.exec_module(m)
RESULT = {"field_58": "Clearinghouse.meta.collateralToken"}
class T(unittest.TestCase):
    def setUp(self):
        self._packet = m.PACKET
        self._generate = m.generate
        m.generate = lambda output=None: dict(RESULT)
    def tearDown(self):
        m.PACKET = self._packet
        m.generate = self._generate
    def test_defect(self):
        # A packet generated into a custom --out must be the packet
        # --check judges; the committed packet differing must not
        # fail (or pass) the check of the named one.
        with tempfile.TemporaryDirectory() as tmp:
            committed = pathlib.Path(tmp) / "committed"
            custom = pathlib.Path(tmp) / "custom"
            committed.mkdir(); custom.mkdir()
            (committed / "evidence.json").write_bytes(b'{"stale": true}\n')
            (custom / "evidence.json").write_bytes(m.render(dict(RESULT)))
            m.PACKET = committed
            self.assertEqual(m.main(["--check", "--out", str(custom)]), 0)
            self.assertEqual((custom / "evidence.json").read_bytes(),
                             m.render(dict(RESULT)))
    def test_control(self):
        # Default --check still judges the committed packet and does
        # not rewrite it.
        with tempfile.TemporaryDirectory() as tmp:
            committed = pathlib.Path(tmp) / "committed"
            committed.mkdir()
            (committed / "evidence.json").write_bytes(m.render(dict(RESULT)))
            m.PACKET = committed
            self.assertEqual(m.main(["--check"]), 0)
            self.assertEqual((committed / "evidence.json").read_bytes(),
                             m.render(dict(RESULT)))
if __name__ == "__main__":
    unittest.main()
