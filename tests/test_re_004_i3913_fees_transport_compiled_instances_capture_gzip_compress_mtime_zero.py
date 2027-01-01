import ast, gzip, unittest
from pathlib import Path
TARGET = Path(__file__).resolve().parents[1] / 'research/work-items/RE-004-i3913-fees-transport-compiled-instances/capture.py'
class GzipCompressMtimeZeroTest(unittest.TestCase):
    def test_every_gzip_compress_pins_mtime_zero(self):
        calls = [n for n in ast.walk(ast.parse(TARGET.read_text(encoding="utf-8")))
                 if isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute)
                 and n.func.attr == "compress"
                 and isinstance(n.func.value, ast.Name) and n.func.value.id == "gzip"]
        self.assertTrue(calls)
        for call in calls:
            kw = {k.arg: k.value for k in call.keywords}
            self.assertIn("mtime", kw)
            self.assertEqual(kw["mtime"].value, 0)
    def test_mtime_zero_header_and_determinism(self):
        blob = gzip.compress(b"canonical evidence", mtime=0)
        self.assertEqual(blob[4:8], b"\x00\x00\x00\x00")
        self.assertEqual(blob, gzip.compress(b"canonical evidence", mtime=0))
    def test_roundtrip_positive_control(self):
        data = b"{\"tag\": \"x\", \"objects\": 3}"
        self.assertEqual(gzip.decompress(gzip.compress(data, 6, mtime=0)), data)
if __name__ == "__main__":
    unittest.main()
