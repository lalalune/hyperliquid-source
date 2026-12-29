import importlib.util, os, pathlib, unittest
TOOL = "node115_thinlto"
_here = pathlib.Path(__file__).resolve().parent
_path = pathlib.Path(__file__).resolve().parents[1] / "tools" / (TOOL + ".py")
_spec = importlib.util.spec_from_file_location(TOOL, _path)
m = importlib.util.module_from_spec(_spec); _spec.loader.exec_module(m)

import types
class T(unittest.TestCase):
    def _run(self):
        captured = []
        def fake_run(args, cwd, check):
            captured.extend(args)
            pathlib.Path(cwd, "mycrate.mycrate.abc.rcgu.o").write_bytes(b"obj")
        orig_sub = m.subprocess
        m.subprocess = types.SimpleNamespace(run=fake_run)
        try:
            out = m.build_objects("src.rs", ["--crate-name", "mycrate"])
        finally:
            m.subprocess = orig_sub
        return captured, out
    def test_mutating_rustc_list_does_not_change_compiler(self):
        orig = m.RUSTC[0]
        try:
            m.RUSTC[0] = "evil-compiler"
            captured, out = self._run()
            self.assertEqual(captured[:3], ["rustup", "run", "1.95.0"])
            self.assertEqual(out, [b"obj"])
        finally:
            m.RUSTC[0] = orig
    def test_well_formed_control(self):
        captured, out = self._run()
        self.assertEqual(captured[:3], ["rustup", "run", "1.95.0"])
        self.assertEqual(out, [b"obj"])
