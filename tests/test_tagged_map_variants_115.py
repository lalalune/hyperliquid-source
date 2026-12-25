"""RE-005 #3912: tagged map variants in compact and indented JSON against node #115."""
import contextlib
import importlib.util
import io
import json
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-005-i3912-tagged-map-variants'
sys.path[:0] = [str(ROOT / 'tools')]
spec = importlib.util.spec_from_file_location('tagged_map_variants', PACKET / 'rebuild.py')
rebuild = importlib.util.module_from_spec(spec)
spec.loader.exec_module(rebuild)


class TaggedMapVariants(unittest.TestCase):
    def setUp(self):
        self.code = (PACKET / 'bodies.bin').read_bytes()
        self.report = json.loads((PACKET / 'comparison.json').read_text())

    def test_record(self):
        image = rebuild.B.Image((ROOT / 'artifacts/node/115/hl-node').read_bytes())
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            rebuild.verify(self.report)
            rebuild.B.replay(image, self.code, self.report)
        self.assertIn(out.getvalue(), (PACKET / 'offline.log').read_text())
        broken = json.loads(json.dumps(self.report))
        operand = next(o for r in broken['records'] for o in r['operands'] if o['role'] == 'callee')
        operand['address'] = hex(int(operand['address'], 16) + 16)
        with contextlib.redirect_stdout(io.StringIO()), self.assertRaises(ValueError):
            rebuild.B.replay(image, self.code, broken)

    def test_windows(self):
        live = {w['id']: w for w in rebuild.B.load_registry(ROOT)['windows'] if w['id'].startswith(rebuild.PREFIX)}
        self.assertEqual(live, {w['id']: w for w in rebuild.windows(self.report)})


if __name__ == '__main__':
    unittest.main()
