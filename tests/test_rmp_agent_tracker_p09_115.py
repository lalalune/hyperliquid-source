"""RE-002 #11389: rmp-serde writers of the AgentTracker and SubAccountTracker IndexMap fields against node #115."""
import contextlib
import io
import importlib.util
import json
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-002-i11389-rmp-agent-tracker-p09'
sys.path[:0] = [str(PACKET), str(ROOT / 'tools'), str(ROOT / 'tests')]
from registry_history import packet_row  # noqa: E402
spec = importlib.util.spec_from_file_location("rmp_agent_tracker_p09", PACKET / "rebuild.py")
rebuild = importlib.util.module_from_spec(spec)
spec.loader.exec_module(rebuild)


class RmpAgentTracker(unittest.TestCase):
    def setUp(self):
        self.code = (PACKET / 'bodies.bin').read_bytes()
        self.report = json.loads((PACKET / 'comparison.json').read_text())

    def test_record(self):
        image = rebuild.Image((ROOT / 'artifacts/node/115/hl-node').read_bytes())
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            rebuild.replay(image, self.code, self.report)
        log_lines = (PACKET / 'offline.log').read_text().splitlines()
        out_lines = out.getvalue().splitlines()
        self.assertTrue(out_lines)
        self.assertTrue(any(log_lines[i:i + len(out_lines)] == out_lines for i in range(len(log_lines) - len(out_lines) + 1)))
        broken = json.loads(json.dumps(self.report))
        operand = next(o for r in broken['records'] for o in r['operands'] if o['role'] == 'callee')
        operand['address'] = hex(int(operand['address'], 16) + 16)
        with self.assertRaises(ValueError):
            rebuild.replay(image, self.code, broken)

    def test_windows(self):
        live = {w['id']: packet_row(self, w, PACKET.name) for w in rebuild.load_registry(ROOT)['windows'] if w['id'].startswith(rebuild.PREFIX)}
        self.assertEqual(live, {w['id']: w for w in rebuild.windows(self.report)})


if __name__ == '__main__':
    unittest.main()
