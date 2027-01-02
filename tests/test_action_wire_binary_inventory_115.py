"""The action-wire function list of node #115 that is decided from the binary (issue #3912)."""
import csv
import hashlib
import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-010-node115-action-wire-binary-inventory'
TARGET = ROOT / 'artifacts/node/115/hl-node'
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
EQUAL = ('raw-equal', 'equal-outside-fields')


def rows(name):
    with (PACKET / name).open() as f:
        return list(csv.DictReader(f, delimiter='\t', quoting=csv.QUOTE_NONE))


def problems(table, summary, match):
    """What is inconsistent; empty for the committed files."""
    out, last = [], 0
    for r in table:
        a, b = int(r['start'], 16), int(r['end'], 16)
        if a < last or b - a != int(r['bytes']):
            out.append('extent ' + r['start'])
        last = b
        if not r['evidence'] or not r['decision']:
            out.append('no evidence ' + r['start'])
        if r['decision'] == 'action-wire' and r['counted'] != 'yes':
            out.append('decision ' + r['start'])
        if r['registered_owner'] == 'action-wire' and not r['registered_dependency'] and r['counted'] != 'yes':
            out.append('left out ' + r['start'])
        if r['decision'] == 'undecided' and not r['would_decide']:
            out.append('nothing would decide ' + r['start'])
    counted = [r for r in table if r['counted'] == 'yes']
    if summary['total_function_windows'] != {'functions': len(counted), 'bytes': sum(int(r['bytes']) for r in counted)}:
        out.append('total')
    for key, state in (('raw_equal_bodies', EQUAL[0]), ('normalized_only_bodies', EQUAL[1])):
        if summary[key] != sum(r['window'] == state for r in counted):
            out.append(key)
    if {r['start'] for r in match} != {r['start'] for r in counted if r['window'] not in EQUAL}:
        out.append('to-match')
    if [int(r['bytes']) for r in match] != sorted((int(r['bytes']) for r in match), reverse=True):
        out.append('order')
    return out


class ActionWireBinaryInventory(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.table, cls.match = rows('action-wire.tsv'), rows('to-match.tsv')
        cls.summary = json.loads((PACKET / 'summary.json').read_text(encoding='utf-8'))

    def test_validator_and_signer_parents(self):
        packet = PACKET.with_name('RE-010-i3912-validator-signer-parents-115')
        output = subprocess.check_output([sys.executable, '-B', str(packet / 'verify.py')], cwd=ROOT)
        self.assertEqual(output, (packet / 'offline.log').read_bytes())
        by_address = {row['start']: row for row in self.table}
        seen = set()
        for line in output.decode().splitlines():
            if line.startswith('0x'):
                address, kind = line.split()[:2]
                row = by_address[address]
                self.assertEqual((row['basis'], row['registered_owner'], row['window']),
                                 ('anchor', 'action-wire', 'raw-equal'))
                self.assertIn(kind, row['evidence'])
                seen.add(address)
        self.assertEqual(len(seen), 14)

    def test_spot_variants_and_profile_fields(self):
        packet = PACKET.with_name('RE-010-i3912-spot-profile-keys-115')
        output = subprocess.check_output([sys.executable, '-B', str(packet / 'verify.py')], cwd=ROOT)
        self.assertEqual(output, (packet / 'selectors.log').read_bytes())
        by_address = {row['start']: row for row in self.table}
        seen = set()
        for line in output.decode().splitlines():
            if line.startswith('0x'):
                address, kind = line.split()[:2]
                row = by_address[address]
                self.assertEqual((row['basis'], row['registered_owner'], row['window']),
                                 ('anchor', 'action-wire', 'raw-equal'))
                self.assertIn(kind, row['evidence'])
                seen.add(address)
        self.assertEqual(len(seen), 11)

    def test_validator_and_signer_selectors(self):
        packet = PACKET.with_name('RE-010-i3912-validator-signer-selectors-115')
        output = subprocess.check_output([sys.executable, '-B', str(packet / 'verify.py')], cwd=ROOT)
        self.assertEqual(output, (packet / 'selectors.log').read_bytes())
        by_address = {row['start']: row for row in self.table}
        seen = set()
        for line in output.decode().splitlines():
            if line.startswith('0x'):
                address, kind = line.split()[:2]
                row = by_address[address]
                self.assertEqual((row['basis'], row['registered_owner'], row['window']),
                                 ('anchor', 'action-wire', 'raw-equal'))
                self.assertIn(kind, row['evidence'])
                seen.add(address)
        self.assertEqual(len(seen), 13)

    def test_sub_deployer_list_and_vote_readers(self):
        packet = PACKET.with_name('RE-010-i3912-four-action-readers-115')
        output = subprocess.check_output([sys.executable, '-B', str(packet / 'verify.py')], cwd=ROOT)
        self.assertEqual(output, (packet / 'offline.log').read_bytes())
        by_address = {row['start']: row for row in self.table}
        for address, size in [('0x38a0bb0', 474), ('0x404a470', 2783),
                              ('0x39a25e0', 6956), ('0x3f95240', 1975)]:
            row = by_address[address]
            self.assertEqual((row['registered_owner'], row['registered_dependency']), ('action-wire', ''))
            self.assertEqual((row['counted'], row['window'], int(row['bytes'])), ('yes', 'raw-equal', size))

    def test_buffered_action_readers(self):
        packet = PACKET.with_name('RE-010-i3912-nested-action-readers-115')
        output = subprocess.check_output([sys.executable, '-B', str(packet / 'verify.py')], cwd=ROOT)
        self.assertEqual(output, (packet / 'offline.log').read_bytes())
        addresses = {line.split()[0] for line in output.decode().splitlines() if line.startswith('0x')}
        selected = [row for row in self.table if row['start'] in addresses]
        self.assertEqual((len(selected), sum(int(row['bytes']) for row in selected)), (18, 63423))
        for row in selected:
            self.assertEqual((row['decision'], row['basis'], row['window']), ('action-wire', 'type', 'raw-equal'))
            self.assertEqual((row['registered_owner'], row['registered_dependency']), ('action-wire', ''))

    def test_json_vote_parents_and_settings(self):
        by_address = {r['start']: r for r in self.table}
        for start, size, label in (
            ('0x2943460', 6707, 'VoteGlobalAction'),
            ('0x4730610', 6707, 'VoteGlobalAction'),
            ('0x28e59c0', 744, 'TwapSettings'),
            ('0x28dcd10', 744, 'TrailingStopSettings'),
        ):
            row = by_address[start]
            self.assertEqual((row['decision'], row['basis'], row['window'], int(row['bytes'])),
                             ('action-wire', 'anchor', 'raw-equal', size))
            self.assertIn(label, row['evidence'])
        packet = PACKET.with_name('RE-010-i3912-vote-json-dispatch-115')
        result = subprocess.run([sys.executable, '-B', str(packet / 'verify.py')],
                                cwd=ROOT, capture_output=True, check=True)
        self.assertEqual(result.stdout, (packet / 'offline.log').read_bytes())

    def test_files_agree(self):
        self.assertEqual(problems(self.table, self.summary, self.match), [])

    def test_corruption_is_noticed(self):
        first = next(i for i, r in enumerate(self.table) if r['counted'] == 'yes' and r['window'] == 'raw-equal')
        for change in ({'bytes': '1'}, {'counted': 'no'}, {'window': 'none'}, {'evidence': ''}):
            bad = [dict(r) for r in self.table]
            bad[first].update(change)
            self.assertTrue(problems(bad, self.summary, self.match), change)
        self.assertTrue(problems(self.table[:first] + self.table[first + 1:], self.summary, self.match))
        self.assertTrue(problems(self.table, self.summary, self.match[1:]))

    def test_progress_uses_this_list(self):
        row = json.loads((ROOT / 'research/progress.json').read_text(encoding='utf-8'))['components']['action-wire']
        self.assertEqual(row['total_function_windows'], self.summary['total_function_windows']['functions'])
        self.assertLessEqual(row['raw_equal_bodies'] + row['normalized_only_bodies'], row['total_function_windows'])
        self.assertIn('research/work-items/RE-010-node115-action-wire-binary-inventory/README.md', row['evidence'])
        self.assertFalse(row['gates']['identity'])

    def test_pretty_set_bole(self):
        r, = [r for r in self.table if r['start'] == '0x46b68e0']
        self.assertEqual((r['basis'], r['bytes'], r['window']), ('anchor', '2683', 'raw-equal'))
        self.assertEqual(r['registered_id'], 'node115-i3912-set-bole-pretty-46b68e0')
        self.assertIn('18 DD branches', r['evidence'])
        self.assertIn('adl.w', r['evidence'])

    def test_pretty_reference_oracle_change(self):
        r, = [r for r in self.table if r['start'] == '0x46b4230']
        self.assertEqual((r['basis'], r['bytes'], r['window']), ('anchor', '899', 'raw-equal'))
        self.assertEqual(r['registered_id'], 'node115-i3912-oracle-pretty-46b4230')
        self.assertIn('UnvalidatedReferenceOracleConfigChange', r['evidence'])
        self.assertIn('0x28e1150', r['evidence'])

    def test_oracle_price_validator(self):
        r, = [r for r in self.table if r['start'] == '0x46c73f0']
        self.assertEqual((r['basis'], r['bytes'], r['window']), ('anchor', '2906', 'raw-equal'))
        self.assertEqual(r['registered_id'], 'node115-i3912-oracle-map-validator-46c73f0')
        self.assertIn('iii and ppp', r['evidence'])
        self.assertIn('pmpo or pmep', r['evidence'])

    def test_hip3_deploy_names(self):
        packet = PACKET.with_name('RE-010-i3912-hip3-deploy-names-115')
        output = subprocess.check_output([sys.executable, '-B', str(packet / 'verify.py')], cwd=ROOT)
        self.assertEqual(output, (packet / 'offline.log').read_bytes())
        by_address = {row['start']: row for row in self.table}
        readers = {}
        for line in output.decode().splitlines():
            if line.startswith('0x'):
                address, method, table, error, size, fields, trials, _ = line.split()
                row = by_address[address]
                self.assertEqual((row['basis'], row['registered_owner'], row['window'], row['bytes']),
                                 ('anchor', 'action-wire', 'raw-equal', size))
                self.assertIn('Hip3DeployAction ' + method, row['evidence'])
                readers.setdefault((table, error), set()).add(method)
        self.assertEqual(len(readers), 5)
        self.assertTrue(all(methods == {'visit_bytes', 'visit_str'} for methods in readers.values()))
        self.assertIn(b'10 equal frames 19132 bytes 125 fields 200 slots 6390 cases', output)

    def test_raw_rate_curve(self):
        packet = PACKET.with_name('RE-010-i3912-raw-rate-curve-115')
        output = subprocess.check_output([sys.executable, '-B', str(packet / 'verify.py')], cwd=ROOT)
        self.assertEqual(output, (packet / 'offline.log').read_bytes())
        by_address = {row['start']: row for row in self.table}
        seen = {}
        for line in output.decode().splitlines():
            if line.startswith('0x'):
                address, *name, size, fields, status = line.split()
                row = by_address[address]
                self.assertEqual((row['basis'], row['registered_owner'], row['window'], row['bytes']),
                                 ('anchor', 'action-wire', 'raw-equal', size))
                self.assertIn(' '.join(name), row['evidence'])
                seen[address] = int(size)
        self.assertEqual((len(seen), sum(seen.values())), (23, 75499))
        self.assertEqual({a for a, n in seen.items() if n == 437}, {'0x22a8690', '0x4519bc0'})
        self.assertIn(b'call 0x22a8690 272 0x1e889a0 5387 5387 match', output)
        self.assertIn(b'call 0x4519bc0 272 0x4020700 5387 5469 extent', output)

    def test_vote_and_deployment_key_readers(self):
        packet = PACKET.with_name('RE-010-i3912-vote-deploy-key-readers-115')
        output = subprocess.check_output([sys.executable, '-B', str(packet / 'verify.py')], cwd=ROOT)
        self.assertEqual(output, (packet / 'offline.log').read_bytes())
        by_address = {row['start']: row for row in self.table}
        readers = {}
        for line in output.decode().splitlines():
            if line.startswith('0x'):
                address, *name, method, table, error, size, fields, trials, _ = line.split()
                row = by_address[address]
                self.assertEqual((row['basis'], row['registered_owner'], row['window'], row['bytes']),
                                 ('anchor', 'action-wire', 'raw-equal', size))
                self.assertIn(' '.join(name + [method]), row['evidence'])
                readers[address] = method
        self.assertEqual(len(readers), 63)
        calls = PACKET.with_name('RE-010-i3912-vote-deploy-selectors-115') / 'offline.log'
        edges = [line.split()[-1] for line in calls.read_text(encoding='utf-8').splitlines() if line.startswith('visit_bytes ')]
        linked = [a for a in edges if a in readers]
        self.assertEqual((len(linked), len(set(linked))), (21, 18))
        self.assertTrue(all(readers[a] == 'visit_bytes' for a in linked))

    def test_vote_and_deployment_selectors(self):
        packet = PACKET.with_name('RE-010-i3912-vote-deploy-selectors-115')
        output = subprocess.check_output([sys.executable, '-B', str(packet / 'verify.py')], cwd=ROOT)
        self.assertEqual(output, (packet / 'offline.log').read_bytes())
        by_address = {row['start']: row for row in self.table}
        selectors = {}
        for line in output.decode().splitlines():
            if not line.startswith('0x'):
                continue
            address, *name, caller, size, fields = line.split(' exact unwind ')[0].split()
            row = by_address[address]
            self.assertEqual((row['basis'], row['registered_owner'], row['window'], row['bytes']),
                             ('anchor', 'action-wire', 'raw-equal', size))
            selectors[address] = ' '.join(name)
            self.assertIn(selectors[address], row['evidence'])
        self.assertEqual(len(selectors), 63)
        for address in ('0x1f9f490', '0x394baf0', '0x567e280'):
            self.assertEqual(selectors[address], 'GasAuctionChange')
        for address in ('0x1fac230', '0x394abd0', '0x56826e0'):
            self.assertEqual(selectors[address], 'GossipPriorityGasAuctionChange')
        shared = 'GasAuctionChange and GossipPriorityGasAuctionChange'
        self.assertEqual({a for a, name in selectors.items() if name == shared}, {'0x1deb540', '0x3f7cd50'})

    def test_five_nested_action_selectors(self):
        packet = PACKET.with_name('RE-010-i3912-five-action-selectors-115')
        output = subprocess.check_output([sys.executable, '-B', str(packet / 'verify.py')], cwd=ROOT)
        self.assertEqual(output, (packet / 'offline.log').read_bytes())
        by_address = {row['start']: row for row in self.table}
        selectors, callers, children = set(), set(), {}
        for line in output.decode().splitlines():
            if line.startswith('visit_bytes '):
                _, selector, child = line.split()
                children[selector] = child
            elif line.startswith('0x'):
                address, *name, caller, size, fields = line.split(' exact unwind ')[0].split()
                row = by_address[address]
                self.assertEqual((row['basis'], row['bytes']), ('anchor', size))
                self.assertIn(' '.join(name), row['evidence'])
                selectors.add(address)
                callers.add(caller)
        self.assertEqual((len(selectors), len(callers), len(children)), (29, 27, 23))
        self.assertEqual(children['0x1fa2c60'], '0x28659c0')
        self.assertNotIn('0x28659c0', {r['start'] for r in rows('undecided.tsv')})
        self.assertEqual(selectors - children.keys(),
                         {'0x1fa2890', '0x39426c0', '0x1dec610', '0x1e1fba0', '0x3f7c4f0', '0x3fb8db0'})
        self.assertTrue(selectors.isdisjoint({'0x1e215b0', '0x3f7acf0', '0x3fbb040'}))
        for address in selectors | callers | set(children.values()):
            row = by_address[address]
            self.assertEqual((row['registered_owner'], row['window']), ('action-wire', 'raw-equal'), address)

    def test_order_setting_selectors(self):
        packet = PACKET.with_name('RE-010-i3912-order-setting-selectors-115')
        output = subprocess.check_output([sys.executable, '-B', str(packet / 'verify.py')], cwd=ROOT)
        self.assertEqual(output, (packet / 'offline.log').read_bytes())
        by_address = {row['start']: row for row in self.table}
        selectors = {}
        for line in output.decode().splitlines():
            if line.startswith('0x') and ' exact unwind ' in line:
                address, *name, size, fields = line.split(' exact unwind ')[0].split()
                row = by_address[address]
                self.assertEqual((row['basis'], row['registered_owner'], row['window'], row['bytes']),
                                 ('anchor', 'action-wire', 'raw-equal', size))
                selectors[address] = ' '.join(name)
                self.assertIn(selectors[address], row['evidence'])
        self.assertEqual(len(selectors), 16)
        self.assertEqual(selectors['0x567f880'], 'TwapSettings')
        self.assertEqual(selectors['0x5681f90'], 'TrailingStopSettings')
        self.assertEqual({a for a, label in selectors.items() if ' or ' in label}, {'0x1defb40', '0x3f7b020'})

    def test_json_order_settings(self):
        packet = PACKET.with_name('RE-010-i3912-json-settings-805-115')
        output = subprocess.check_output([sys.executable, '-B', str(packet / 'verify.py')], cwd=ROOT)
        self.assertEqual(output, (packet / 'offline.log').read_bytes())
        settings = {
            '0x46af290': ('TrailingStopSettings', 'mmm', '126'),
            '0x46b79c0': ('TwapSettings', 'kkk', '124'),
        }
        for start, terms in settings.items():
            row, = [r for r in self.table if r['start'] == start]
            self.assertEqual((row['basis'], row['bytes'], row['window']), ('anchor', '805', 'raw-equal'))
            self.assertEqual(row['registered_id'], 'node115-i3912-json-settings-' + start[2:])
            self.assertEqual(row['counted'], 'yes')
            for term in terms:
                self.assertIn(term, row['evidence'])

    def test_functions_without_a_body(self):
        executors = ['0x28cd7a0', '0x538cd30', '0x5397b50']
        validators = {
            '0x28faf90': '0x28cd7a0',
            '0x53c3830': '0x5397b50',
            '0x53c3c00': '0x538cd30',
        }
        self.assertEqual([r['start'] for r in self.match],
                         executors + list(validators) + ['0x46c83b0'])
        gas, = [r for r in self.table if r['start'] == '0x46c6460']
        self.assertEqual((gas['window'], gas['registered_id']), ('raw-equal', 'node115-i3912-gas-auction-json-46c6460'))
        order, = [r for r in self.table if r['start'] == '0x2893980']
        self.assertEqual((order['counted'], order['window'], order['registered_id']),
                         ('yes', 'raw-equal', 'node115-i3912-order-pretty-2893980'))
        for start, name in [('0x20f00b0', 'node115-i3912-multisig-payload-20f00b0'),
                            ('0x421ad40', 'node115-action-wire-oid-or-cloid-json-421ad40'),
                            ('0x421af50', 'node115-action-wire-oid-or-cloid-rmp-421af50'),
                            ('0x3bee640', 'node115-i3912-delayed-action-3bee640')]:
            row, = [r for r in self.table if r['start'] == start]
            self.assertEqual((row['counted'], row['window'], row['registered_id']), ('yes', 'raw-equal', name))
        for r in self.match:
            if r['start'] in executors:
                self.assertIn('l1/src/action/vote_global.rs:1504', r['evidence'])
            elif r['start'] == '0x46c83b0':
                self.assertEqual((r['basis'], r['bytes'], r['window']), ('anchor', '701', 'none'))
                self.assertIn('UnvalidatedReferenceOracleConfigChange', r['evidence'])
                self.assertIn('TT', r['evidence'])
            else:
                self.assertEqual((r['basis'], r['bytes'], r['window']), ('anchor', '963', 'none'))
                self.assertIn('ww and xx', r['evidence'])
                self.assertIn(validators[r['start']], r['evidence'])

    def test_rules_do_not_open_the_registry(self):
        for path in (PACKET / 'tool').glob('*.py'):
            self.assertNotIn("read_text())['shards']", path.read_text(encoding='utf-8'), path.name)
            self.assertNotIn('load_registry', path.read_text(encoding='utf-8'), path.name)

    @unittest.skipUnless(TARGET.is_file(), 'node #115 is not in this checkout')
    def test_extents(self):
        data = TARGET.read_bytes()
        if hashlib.sha256(data).hexdigest() != SHA:
            self.skipTest('node #115 is not materialized')
        sys.path.insert(0, str(ROOT / 'tools'))
        import fde_extents
        extents = {r['start']: r['end'] for r in fde_extents.fde_extents(data)[1]}
        for r in self.table:
            self.assertEqual(extents[int(r['start'], 16)], int(r['end'], 16), r['start'])


if __name__ == '__main__':
    unittest.main()
