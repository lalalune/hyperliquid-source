import ast, tempfile, unittest
from pathlib import Path
TOOL = Path(__file__).resolve().parents[1] / 'tools/packet_x5_stored_pointer_readers.py'
class StrictReadTextEncodingTest(unittest.TestCase):
    def test_every_read_text_pins_utf8(self):
        tree = ast.parse(TOOL.read_text(encoding="utf-8"))
        calls = [n for n in ast.walk(tree) if isinstance(n, ast.Call)
                 and isinstance(n.func, ast.Attribute) and n.func.attr == 'read_text']
        self.assertTrue(calls)
        for n in calls:
            kw = {k.arg: k.value for k in n.keywords}
            self.assertIn('encoding', kw, 'bare Path.read_text() uses the locale-preferred encoding')
            self.assertIn(ast.literal_eval(kw['encoding']), ('utf-8', 'utf8', 'utf-8-sig', 'ascii'))
        self.assertEqual(len(calls), 1)
    def test_utf8_round_trip_positive_control(self):
        text = 'caf\u00e9 \u2014 \u2713'
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / 'evidence.txt'
            p.write_bytes(text.encode('utf-8'))
            self.assertEqual(p.read_text(encoding='utf-8'), text)
            # A non-UTF-8 locale encoding silently mojibakes the same bytes
            # instead of failing where the encoding was left implicit.
            self.assertNotEqual(p.read_bytes().decode('cp1252'), text)
if __name__ == '__main__': unittest.main()
