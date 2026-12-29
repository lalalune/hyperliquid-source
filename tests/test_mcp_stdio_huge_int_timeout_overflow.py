import importlib.util, os, pathlib, unittest
TOOL = "mcp_stdio"
_here = pathlib.Path(__file__).resolve().parent
_path = pathlib.Path(__file__).resolve().parents[1] / "tools" / (TOOL + ".py")
import sys, types
_spec = importlib.util.spec_from_file_location(TOOL, _path)
m = importlib.util.module_from_spec(_spec); _spec.loader.exec_module(m)

class _Stream:
    def __init__(self, lines): self.lines = list(lines)
    def readline(self):
        return self.lines.pop(0) if self.lines else b""

class T(unittest.TestCase):
    def test_defect(self):
        reader = m.JsonLineReader(_Stream([]))
        with self.assertRaises(ValueError):
            reader.receive(1, timeout=10 ** 400)
    def test_control(self):
        reader = m.JsonLineReader(
            _Stream([b'{"jsonrpc":"2.0","id":1,"result":"ok"}\n']))
        self.assertEqual(reader.receive(1, timeout=5), "ok")

if __name__ == "__main__":
    unittest.main()
