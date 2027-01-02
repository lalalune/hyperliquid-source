"""Owner evidence of the fees callees without a window (RE-004-i3913-fees-callee-owner-evidence)."""
import importlib.util, json, unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-004-i3913-fees-callee-owner-evidence'
spec = importlib.util.spec_from_file_location('fees_callee_owners', PACKET / 'owners.py')
owners = importlib.util.module_from_spec(spec)
spec.loader.exec_module(owners)


@unittest.skipUnless((ROOT / 'artifacts/node/115/hl-node').is_file(), 'node #115 is not here')
class Owners(unittest.TestCase):
    def test_facts_and_controls(self):
        rows = json.loads((PACKET / 'owners.json').read_text(encoding='utf-8'))['functions']
        self.assertEqual(len(rows), 14)
        node = owners.Node()
        callers = node.callers({int(r['address'], 16) for r in rows})
        owners.check(node, rows, callers)
        owners.controls(node, rows, callers)


if __name__ == '__main__':
    unittest.main()
