import importlib.util, pathlib, sys, types, unittest
TOOL = "re003_x86_115_check"
_path = pathlib.Path(__file__).resolve().parents[1] / "tools" / (TOOL + ".py")
class _Stub(types.ModuleType):
    def __getattr__(self, name):
        if name == "MASK":
            return {8: (1 << 64) - 1}
        if name == "EvidenceError":
            return type("EvidenceError", (Exception,), {})
        return 0
_x = _Stub("x86_115"); _x.decode = lambda read, va: None
sys.modules["x86_115"] = _x
_spec = importlib.util.spec_from_file_location(TOOL, _path)
m = importlib.util.module_from_spec(_spec); _spec.loader.exec_module(m)

class T(unittest.TestCase):
    def test_defect(self):
        # A window that is nothing but legacy prefixes (an over-long
        # prefix run is exactly what makes the decoder stop) must
        # yield an empty stop key, not crash the survey with
        # IndexError; likewise an empty window.
        self.assertEqual(m.prefix_key(b"\x66" * 16), "")
        self.assertEqual(m.prefix_key(b""), "")
        self.assertEqual(m.prefix_key(b"\xf3\x48"), "")
    def test_control(self):
        # Ordinary windows key on the opcode bytes in both versions.
        self.assertEqual(m.prefix_key(b"\x66\x0f\x1f\x44"), "0f1f44")
        self.assertEqual(m.prefix_key(b"\x48\x89\xd8"), "89d8")
        self.assertEqual(m.prefix_key(b"\x90\x90"), "9090")
if __name__ == "__main__":
    unittest.main()
