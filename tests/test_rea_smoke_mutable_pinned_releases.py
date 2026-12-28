import importlib.util, os, pathlib, sys, types, unittest
TOOL = "rea_smoke"
_here = pathlib.Path(__file__).resolve().parent
_path = pathlib.Path(__file__).resolve().parents[1] / "tools" / (TOOL + ".py")
_spec = importlib.util.spec_from_file_location(TOOL, _path)
m = importlib.util.module_from_spec(_spec)
_art = types.ModuleType("artifacts")
_art.ROOT = pathlib.Path("/tmp")
_art.check = lambda *a: None
_art.load_manifest = lambda *a: {"files": []}
sys.modules["artifacts"] = _art
_spec.loader.exec_module(m)


class TestReaSmoke(unittest.TestCase):
    def test_cleared_releases_still_demands_115_target(self):
        saved = list(m.RELEASES)
        try:
            m.RELEASES.clear()
            with self.assertRaises(ValueError):
                m.validate_config({"version": "1", "targets": {"999": "x"}})
        finally:
            m.RELEASES[:] = saved

    def test_well_formed_config_passes(self):
        config = {"version": "1", "targets": {"115": "bin/node"}}
        self.assertIs(m.validate_config(config), config)


if __name__ == "__main__":
    unittest.main()
