import importlib.util, pathlib, sys, tempfile, types, unittest
from unittest import mock
TOOL = "hyperliquidity_seed_115"
_path = pathlib.Path(__file__).resolve().parents[1] / "tools" / (TOOL + ".py")
_cpu = types.ModuleType("decimal_scaled_u64")
_cpu.U64 = (1 << 64) - 1; _cpu.STACK = 0x200000; _cpu.INPUT = 0x100000
_cpu.RDX = 2; _cpu.RDI = 7; _cpu.PREFIXES = set()
_cpu.Machine = object; _cpu.Image = lambda data: object()
class _ToolError(Exception): pass
class _Done(Exception): pass
_cpu.ToolError = _ToolError; _cpu.Done = _Done
sys.modules["decimal_scaled_u64"] = _cpu
_spec = importlib.util.spec_from_file_location(TOOL, _path)
m = importlib.util.module_from_spec(_spec); _spec.loader.exec_module(m)

def _wire(out, detected_at):
    node = out / "node"; node.write_bytes(b"x")
    m.TARGET = node; m.CASES = 0; m.CONTROL_CASES = 1
    m.SPEC_MUTANTS = (("mut", "meaning"),); m.BYTE_PATCHES = ()
    m.check_digest = lambda data: True
    m.init = lambda image: None
    m.body_extent = lambda image, start: m.SIZE if start == m.ENTRY else m.CAP_SIZE
    m.run_cases = lambda image, count, mut=(): detected_at
    m.misc_controls = lambda image: []
    m.MESSAGES = {n: b"x" * m.MSG_LEN[n] for n in m.MSG}

class T(unittest.TestCase):
    def test_defect(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = pathlib.Path(tmp)
            (out / "callees.tsv").write_text("sentinel\n")
            _wire(out, None)
            with mock.patch.object(sys, "argv", ["tool", "--out", str(out)]):
                with self.assertRaises(SystemExit):
                    m.main()
            self.assertEqual((out / "callees.tsv").read_text(), "sentinel\n")
            self.assertFalse((out / "measure.json").exists())
    def test_control(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = pathlib.Path(tmp)
            _wire(out, 0)
            with mock.patch.object(sys, "argv", ["tool", "--out", str(out)]):
                m.main()
            self.assertIn("spec:mut", (out / "controls.tsv").read_text())
            self.assertTrue((out / "measure.json").exists())
if __name__ == "__main__":
    unittest.main()
