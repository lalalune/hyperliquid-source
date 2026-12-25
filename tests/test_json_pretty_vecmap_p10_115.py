"""RE-002 #11389: serde_json pretty writers over a vector map of (value, key) rows against node #115."""
import contextlib
import io
import importlib.util
import json
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tests"))
from replaced_rows import packet_rows  # noqa: E402
PACKET = ROOT / 'research/work-items/RE-002-i11389-pretty-vecmap-p10'
sys.path[:0] = [str(PACKET), str(ROOT / 'tools')]
from packet_files import packet_row  # noqa: E402
spec = importlib.util.spec_from_file_location("json_pretty_vecmap_p10", PACKET / "rebuild.py")
rebuild = importlib.util.module_from_spec(spec)
spec.loader.exec_module(rebuild)


class JsonPrettyVecMap(unittest.TestCase):
    def setUp(self):
        self.code = (PACKET / 'bodies.bin').read_bytes()
        self.report = json.loads((PACKET / 'comparison.json').read_text())

    def test_record(self):
        image = rebuild.Image((ROOT / 'artifacts/node/115/hl-node').read_bytes())
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            rebuild.replay(image, self.code, self.report)
        self.assertIn(out.getvalue(), (PACKET / 'offline.log').read_text())
        broken = json.loads(json.dumps(self.report))
        operand = next(o for r in broken['records'] for o in r['operands'] if o['role'] == 'callee')
        operand['address'] = hex(int(operand['address'], 16) + 16)
        with self.assertRaises(ValueError):
            rebuild.replay(image, self.code, broken)

    def test_windows(self):
<<<<<<< HEAD
        live = {w['id']: packet_row(w, PACKET.name) for w in rebuild.load_registry(ROOT)['windows'] if w['id'].startswith(rebuild.PREFIX)}
=======
        rows = [w for w in rebuild.load_registry(ROOT)['windows'] if w['id'].startswith(rebuild.PREFIX)]
        live = {w['id']: w for w in packet_rows(ROOT, rows, PACKET.name)}
>>>>>>> origin/main
        self.assertEqual(live, {w['id']: w for w in rebuild.windows(self.report)})


if __name__ == '__main__':
    unittest.main()
