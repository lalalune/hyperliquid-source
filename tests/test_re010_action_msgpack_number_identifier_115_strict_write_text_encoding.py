import ast, tempfile, unittest
from pathlib import Path
TOOL = Path(__file__).resolve().parents[1] / 'tools/re010_action_msgpack_number_identifier_115.py'
class StrictWriteTextEncodingTest(unittest.TestCase):
    def test_every_write_text_pins_utf8(self):
        tree = ast.parse(TOOL.read_text(encoding="utf-8"))
        calls = [n for n in ast.walk(tree) if isinstance(n, ast.Call)
                 and isinstance(n.func, ast.Attribute) and n.func.attr == 'write_text']
        self.assertTrue(calls)
        for n in calls:
            kw = {k.arg: k.value for k in n.keywords}
            self.assertIn('encoding', kw, 'bare Path.write_text() uses the locale-preferred encoding')
            self.assertIn(ast.literal_eval(kw['encoding']), ('utf-8', 'utf8', 'utf-8-sig', 'ascii'))
        self.assertEqual(len(calls), 2)
    def test_utf8_write_round_trip_positive_control(self):
        text = 'caf\u00e9 \u2014 \u2713'
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / 'evidence.txt'
            p.write_text(text, encoding='utf-8')
            self.assertEqual(p.read_bytes(), text.encode('utf-8'))
            self.assertEqual(p.read_text(encoding='utf-8'), text)
            # A legacy locale encoding writes different bytes for the same text.
            self.assertNotEqual(text.encode('cp1252', errors='replace'), text.encode('utf-8'))
if __name__ == '__main__': unittest.main()
