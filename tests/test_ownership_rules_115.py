"""The owner rules for foundation, assets, vaults, l1-shared and staking (RE-001 #11362, node #115)."""
import copy
import hashlib
import importlib.util
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-001-node115-ownership-rules'
spec = importlib.util.spec_from_file_location('ownership_rules_check', PACKET / 'check.py')
check = importlib.util.module_from_spec(spec)
spec.loader.exec_module(check)


class OwnershipRules(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.rows = check.table('effects.tsv')
        cls.by = {r['address']: r for r in cls.rows}
        cls.travel = {(r['file'], int(r['line'])): r for r in check.table('travelling-lines.tsv')}
        cls.types = check.table('types.tsv')
        cls.ruled = check.table('type-owners.tsv', PACKET.parent / 'RE-001-node115-function-owners')

    def errors(self, change=None, address=None):
        rows = self.rows
        if address:
            rows = [copy.copy(r) if r['address'] == address else r for r in rows]
            next(r for r in rows if r['address'] == address).update(change)
        return check.check_tables(rows, self.travel, self.types, self.ruled)

    def test_manifest(self):
        listed = dict(reversed(x.split('  ')) for x in (PACKET / 'MANIFEST.sha256').read_text().splitlines())
        self.assertEqual(set(listed), {p.name for p in PACKET.iterdir() if p.is_file() and p.name != 'MANIFEST.sha256'})
        for name, digest in listed.items():
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)

    def test_tables_follow_the_rules(self):
        self.assertEqual(self.errors(), [])
        self.assertEqual(len(self.rows), 13561)

    def test_corrupted_rows_are_found(self):
        self.assertIn('0x2bb7270: a weak row changes an owner', self.errors({'strength': 'weak'}, '0x2bb7270'))
        self.assertIn('0x2bb7270: R5a without a line that stays at home', self.errors({'evidence': 'l1/src/qtys/impl_wei.rs:6'}, '0x2bb7270'))
        self.assertIn('0x529bdc0: change is retag, not keep',
                      self.errors({'owner_on_main': 'foundation', 'owner_under_rules': 'foundation/vendored-crates'}, '0x529bdc0'))
        peer = next(r['address'] for r in self.rows if r['scope'] == 'peer')
        self.assertIn(f'{peer}: scope is wrong', self.errors({'scope': 'five'}, peer))
        types = [dict(t, owner='evm') if t['type'] == 'EvmContract' else t for t in self.types]
        self.assertEqual(len(check.check_tables(self.rows, self.travel, types, self.ruled)), 1)

    def test_answers_to_the_review(self):
        def owner(*addresses):
            return {(self.by[a]['owner_under_rules'], self.by[a]['rule']) for a in addresses}
        self.assertEqual(owner('0x2d1ee60', '0x38bcf50', '0x51882a0'), {('l1-shared', 'R1')})
        self.assertEqual(owner('0x4773b90'), {('transport', 'R1')})
        self.assertEqual(owner('0x529bdc0'), {('l1-shared', 'R7')})
        self.assertEqual(owner('0x293f140', '0x3d31450', '0x5aafb70', '0x293d950', '0x44f9e90', '0x4e0b9b0', '0x37bb6a0', '0x5674390', '0x2830170'),
                         {('foundation/vendored-crates', 'R2')})
        self.assertEqual({o for o, _ in owner('0x2db3010', '0x3cc73d0', '0x4dcd720', '0x3877970', '0x4fea6a0')}, {'foundation'})
        self.assertEqual(owner('0x1885960', '0x2a9f350', '0x2c8c360', '0x18a2700', '0x5637af0'), {('foundation/rust-core', 'R2')})
        self.assertEqual(owner('0x2bef4a0', '0x54cb650', '0x54cb960'), {('vaults', 'R4')})
        self.assertEqual(owner('0x2bb52a0', '0x2bb7270', '0x2bb98a0', '0x548ebd0', '0x5491190', '0x2c62820', '0x55defd0', '0x55e16d0'), {('l1-shared', 'R5a')})
        self.assertEqual({r['strength'] for r in self.rows if r['rule'] in ('R5', 'R6', 'R7')}, {'weak'})

    @unittest.skipUnless(check.TARGET.exists(), 'node #115 is not here')
    def test_target(self):
        some = [r for i, r in enumerate(self.rows) if i % 40 == 0 or r['rule'] == 'R5a']
        self.assertEqual(check.check_target(some, self.travel), [])
        wrong = [dict(self.by['0x2db3010'], rule='R2', owner_under_rules=check.CORE, evidence='drop glue by the body'),
                 dict(self.by['0x2bb7270'], evidence='l1/src/oracle.rs:1'), dict(self.by['0x529bdc0'], body='0' * 12)]
        self.assertEqual(len(check.check_target(wrong, {})), 3)


if __name__ == '__main__':
    unittest.main()
