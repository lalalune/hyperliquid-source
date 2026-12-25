"""RE-002 #11389: ContentSerializer PerpCoin / config-change pair writer against node #115."""
import contextlib
import io
import importlib.util
import json
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-002-i11389-p10-content-oracle-pairs'
sys.path.insert(0, str(ROOT / "tools"))
from packet_files import as_registered  # noqa: E402
sys.path[:0] = [str(PACKET), str(ROOT / 'tools')]
spec = importlib.util.spec_from_file_location("content_oracle_pairs_p10", PACKET / "rebuild.py")
rebuild = importlib.util.module_from_spec(spec)
spec.loader.exec_module(rebuild)


class ContentOraclePairs(unittest.TestCase):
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
        expected = {w['id']: w for w in rebuild.windows(self.report)}
        live = {w['id']: w for w in as_registered(rebuild.load_registry(ROOT)['windows'], PACKET.name) if w['id'].startswith(rebuild.PREFIX)}
        self.assertEqual(set(live), set(expected))
        for wid, want in expected.items():
            cur = live[wid]
            while cur != want and 'prior_candidate' in cur:
                cur = cur['prior_candidate']
            self.assertEqual(cur, want)
            self.assertEqual((live[wid]['start'], live[wid]['end'], live[wid]['target_body_sha256']),
                             (want['start'], want['end'], want['target_body_sha256']))


if __name__ == '__main__':
    unittest.main()
