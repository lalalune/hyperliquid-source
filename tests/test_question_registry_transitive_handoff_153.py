import importlib, importlib.util, os, sys, unittest
from pathlib import Path
def load(name):
    root = Path(__file__).resolve().parents[1]
    tools = root/'tools' if (root/'tools').is_dir() else root/'green'/'tools'
    sys.path.insert(0, str(tools))
    override = os.environ.get('MODULE_PATH')
    if override:
        spec = importlib.util.spec_from_file_location(name, override)
        mod = importlib.util.module_from_spec(spec); sys.modules[name] = mod
        spec.loader.exec_module(mod); return mod
    return importlib.import_module(name)
q = load('question_registry')
KNOWN = {'qcp-a'}
H1 = 'https://github.com/lalalune/hyperliquid-source/pull/1'
H2 = 'https://github.com/lalalune/hyperliquid-source/pull/2'
H3 = 'https://github.com/lalalune/hyperliquid-source/pull/3'
def grant(rev, owner, handoff, supersedes, prior_work, day):
    return {'question_id': 'qcp-a', 'definition_revision': 'd1', 'owner': owner,
            'reservation_revision': rev, 'granted_at': f'2026-01-{day:02d}T00:00:00Z',
            'expires_at': f'2026-01-{day + 1:02d}T00:00:00Z', 'handoff_url': handoff,
            'supersedes': supersedes, 'prior_work': prior_work}
def ledger(prior_work3):
    return {'schema_version': 1, 'coordinator': 'coord',
            'updated_at': '2026-01-05T00:00:00Z',
            'grants': [grant(1, 'alice', H1, None, [], 1),
                       grant(2, 'alice', H2, 1, [], 2),
                       grant(3, 'bob', H3, 2, prior_work3, 3)]}
class T(unittest.TestCase):
    def test_reassignment_must_preserve_earlier_handoff(self):
        with self.assertRaises(ValueError):
            q.validate_reservations(ledger([H2]), KNOWN)
    def test_reassignment_with_all_handoffs_accepted(self):
        q.validate_reservations(ledger([H1, H2]), KNOWN)
    def test_reassign_collects_transitive_handoffs(self):
        led = ledger([])
        led['grants'] = led['grants'][:2]
        new = q.reassign_reservation(
            led, question_id='qcp-a', new_owner='bob', definition_revision='d1',
            granted_at='2026-01-03T00:00:00Z', expires_at='2026-01-04T00:00:00Z',
            handoff_url=H3, known_question_ids=KNOWN)
        self.assertEqual(set(new['prior_work']), {H1, H2})
if __name__ == '__main__': unittest.main()
