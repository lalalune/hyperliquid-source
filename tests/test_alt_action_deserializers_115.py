"""Offline replay of the #115 `Action` decoder matches."""
import copy
import importlib.util
import json
from pathlib import Path
import re
import struct
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-010-alt-action-deserializers'
spec = importlib.util.spec_from_file_location('alt_action_deserializers', PACKET / 'rebuild.py')
packet = importlib.util.module_from_spec(spec)
spec.loader.exec_module(packet)

# Arrays of variant names in the target, by source module and enum.
VARIANTS = {
    'lib': {'Action': 0x644cc40},
    'deploy': {'Hip3DeployAction': 0x643ef28, 'SpotDeployAction': 0x643f048, 'Hip3StarOperation': 0x643f8d8},
    'outcome': {'OutcomeDeployOperation': 0x643fe38, 'UnvalidatedTemplateRole': 0x643ff78},
    'types': {'Tif': 0x6432898, 'GroupingSerde': 0x642edd0, 'EthEventKind': 0x643e050, 'LiquidateRequest': 0x6432bb8},
    'user': {'UserOutcomeAction': 0x643fa38, 'CSignerAction': 0x6446450},
    'vote_global': {'SetUsdcEvmContract': 0x643f948, 'GossipPriorityGasAuctionChange': 0x643f188,
                    'SetGossipPriority': 0x643f928, 'ValidatorL1VoteAction': 0x64400b8, 'SetUsdcRouting': 0x643e128,
                    'SetBole': 0x643e4a8, 'VoteGlobalAction': 0x643f1a8},
}

# Target-specialized variant literals distinguish these copies from the Chain
# and SubDeployerVariant projections (issue #11362 and RE-002-node115-serde-user-abstraction).
REVIEWED_OWNERS = packet.REVIEWED_OWNERS



def exchange_lead_restore():
    """moved.restore limited to the exchange-lead derived-code moves (issue 3919) and the later owner moves of
    this packet's windows in RE-001 moved-windows.tsv (for example the bridge-lead move of 0x29209a0, issue 3917);
    earlier moves stay in REVIEWED_OWNERS."""
    import runpy
    owners = ROOT / 'research/work-items/RE-001-node115-function-owners'
    restore = runpy.run_path(str(owners / 'moved.py'))['restore']
    ids = {r['window_id'] for r in runpy.run_path(str(owners / 'exchange_moves.py'))['rows']()}
    moved = (owners / 'moved-windows.tsv').read_text(encoding='utf-8').splitlines()[1:]
    ids |= {r[1] for r in (line.split('\t') for line in moved)
            if r[1].startswith(packet.PREFIX) and int(r[0], 16) not in REVIEWED_OWNERS}

    def whole(window):
        """The move also changed the record that a later packet keeps in prior_candidate."""
        if window.get('id') in ids:
            window = restore([window])[0]
        prior = window.get('prior_candidate')
        return dict(window, prior_candidate=whole(prior)) if isinstance(prior, dict) else window

    return lambda windows: [whole(w) for w in windows]


class ActionDeserializers(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.image = packet.Image(packet.NODE.read_bytes())
        cls.document = json.loads((PACKET / 'comparison.json').read_text(encoding='utf-8'))
        cls.records = packet.unpack(cls.document)
        cls.data = (PACKET / 'bodies.bin').read_bytes()
        shard = json.loads(packet.SHARD.read_text(encoding='utf-8'))['windows']
        cls.windows = [w for w in shard if w["id"].startswith(packet.PREFIX)]

    def rejects(self, records, data, message):
        with self.assertRaisesRegex(ValueError, message):
            packet.measure(self.image, records, data)

    def record(self, test):
        return copy.deepcopy(next(r for r in self.records if test(r)))

    def test_every_record_replays(self):
        total = packet.measure(self.image, self.records, self.data)
        self.assertEqual(total['functions'], len(self.records))
        self.assertGreater(total['checked_operands'], 10_000)
        self.assertEqual(json.loads(json.dumps(packet.pack(self.records))), self.document)

    def test_changed_code_and_bounds_are_rejected(self):
        for record in self.records[::50]:
            at = record['source_offset']
            changed = self.data[:at] + bytes([self.data[at] ^ 1]) + self.data[at + 1:]
            self.rejects([record], changed, 'source body')
            forged = dict(record, source_body_sha256=packet.digest(changed[at:at + record['end'] - record['start']]))
            self.rejects([forged], changed, 'differs')
            self.rejects([dict(record, end=record['end'] - 1)], self.data, 'not a whole function')

    def test_other_referents_are_rejected(self):
        for kind in ('bytes', 'table', 'strings'):
            record = self.record(lambda r: any(w[0] == kind for w in r['refers']))
            what = next(w for w in record['refers'] if w[0] == kind)
            if kind == 'bytes':
                what[1] = f'{int(what[1][:2], 16) ^ 1:02x}' + what[1][2:]
            elif kind == 'table':
                what[1] = [entry + 1 for entry in what[1]]
            else:
                what[1][0] = what[1][0] + '78'
            self.rejects([record], self.data, 'refers to something else')

    def test_expectation_strings_tell_twins_apart(self):
        """The same decoder of two types differs only in the strings it refers to."""
        by_code = {}
        for r in self.records:
            if packet.types(r):
                by_code.setdefault(r['source_body_sha256'], {}).setdefault(tuple(packet.types(r)), r)
        twins = next(list(v.values()) for v in by_code.values() if len(v) > 1)
        swapped = dict(twins[0], refers=twins[1]['refers'])
        self.rejects([swapped], self.data, 'refers to something else')

    def test_a_record_found_through_its_caller_needs_that_caller(self):
        record = self.record(lambda r: not isinstance(r['basis'], str))
        caller = self.record(lambda r: r['start'] == record['basis'])
        while not isinstance(caller['basis'], str):
            record, caller = caller, self.record(lambda r: r['start'] == caller['basis'])
        packet.measure(self.image, [caller, record], self.data)
        self.rejects([caller, dict(record, symbol='other')], self.data, 'no accepted caller')
        self.rejects([dict(record, basis='code')], self.data, 'lacks evidence')

    def test_an_untied_generic_cannot_name_a_type(self):
        """A library caller that names no type calls many decoders of the same shape."""
        reached = packet.reached(self.image, self.records)
        by_start = {r['start']: r for r in self.records}
        tied = lambda r: packet.own(r['symbol']) or packet.types(r) or r['start'] in reached
        pairs = ((caller, by_start.get(self.image.operand(caller['start'], f['offset'])), k)
                 for caller in self.records if not tied(caller)
                 for k, f in enumerate(caller['relocations']) if f['kind'] == packet.PLT32)
        caller, record, k = next(p for p in pairs if p[1] and packet.own(p[1]['symbol']))
        named = dict(caller, refers=list(caller['refers']))
        named['refers'][k] = ['symbol', record['symbol']]
        self.rejects([named, dict(record, basis=caller['start'])], self.data, 'untied caller')

    def test_library_generic_needs_enough_code(self):
        record = self.record(lambda r: r['basis'] == 'code')
        fields = list(zip(record['relocations'], record['refers']))
        self.assertIsNone(packet.evidence(record['symbol'], 4 * len(fields) + 127, fields))
        self.assertIsNone(packet.evidence(packet.CRATE, 10_000, fields))

    def test_enum_order_is_the_targets(self):
        for module, enums in VARIANTS.items():
            source = (ROOT / f'src/node115-alt-trading-action-deserialize/src/{module}.rs').read_text(encoding='utf-8')
            for name, start in enums.items():
                pattern = rf'^( *)((?:#\[[^\n]*\]\n *)+)pub enum {name} {{\n(.*?)\n\1}}'
                indent, attributes, body = re.search(pattern, source, re.S | re.M).groups()
                body = re.sub(f'^{indent}', '', body, flags=re.M)
                camel = 'rename_all = "camelCase"' in attributes
                ours = []
                for above, variant in re.findall(r'((?:^    #\[.*\]\n)*)^    (\w+)', body, re.M):
                    renamed = re.search(r'rename = "(.*?)"', above)
                    ours.append(renamed[1] if renamed else variant[0].lower() + variant[1:] if camel else variant)
                names = [self.image.at(self.image.pointers[at], struct.unpack('<Q', self.image.at(at + 8, 8))[0]).decode()
                         for at in range(start, start + 16 * len(ours), 16)]
                self.assertEqual(ours, names, name)

    def test_user_abstraction_by_callers_and_names(self):
        # Same five-variant outer body as the SubDeployerVariant projection.
        import runpy
        moved = runpy.run_path(str(ROOT / 'research/work-items/RE-001-node115-function-owners/moved.py'))
        words = ['d', 'default', 'dexAbstraction', 'e', 'disabled', 'i', 'z', 'u',
                 'unifiedAccount', 'p', 'portfolioMargin']
        expected = (('action-wire', 'Deserialize for SubDeployerVariant'),
                    ('exchange', 'Deserialize for UserAbstraction'))
        for outer, unit, tagged, leaf, table in [
            (0x2416260, 0x1e1fd30, 0x1dee3a0, 0x23c5330, 0x642f2b0),
            (0x3c2a060, 0x3fb8420, 0x3f7f170, 0x3bdd050, 0x6476060),
        ]:
            window, = [w for w in self.windows if w['start'] == outer]
            old, = moved['restore']([window])
            self.assertEqual(tuple((w['component'], w['label']) for w in (old, window)), expected)
            self.assertEqual({k for k in old if old[k] != window[k]}, {'component', 'label'})
            mine = window  # a later packet may keep this packet's record in prior_candidate
            while PACKET.name not in mine['evidence']:
                mine = mine['prior_candidate']
                for k in ('id', 'start', 'end', 'component', 'target_body_sha256'):
                    self.assertEqual(mine[k], window[k])
            path, key, field = mine['relocations']['pointer']
            self.assertEqual((path, field), ('sources', 'relocations'))
            self.assertIn('SubDeployerVariant', self.document['sources'][key]['symbol'])
            for start, offset, target in [(outer, 128, unit), (outer, 219, tagged),
                                          (unit, 202, leaf), (tagged, 176, leaf)]:
                self.assertEqual(self.image.at(start + offset - 1, 1), b'\xe8')
                self.assertEqual(self.image.operand(start, offset), target)
            self.assertEqual(self.image.operand(leaf, 243), table)
            self.assertEqual(self.image.at(leaf + 247, 5), b'\xb9\x0b\0\0\0')
            for i, word in enumerate(words):
                cell = table + 16 * i
                self.assertEqual(self.image.at(cell, 16), struct.pack('<QQ', 0, len(word)))
                self.assertEqual(self.image.at(self.image.pointers[cell], len(word)), word.encode())

    def test_registered_windows_come_from_records(self):
        called, again = packet.reached(self.image, self.records), packet.reused(self.records)
        want = {r['start']: packet.window(r, self.image, called, again) for r in self.records}
        self.assertGreater(len(self.windows), 0)
        restore = exchange_lead_restore()
        for window in restore(self.windows):
            expected = copy.deepcopy(want[window['start']])
            if window['start'] in REVIEWED_OWNERS:
                expected['component'], expected['label'] = REVIEWED_OWNERS[window['start']]
            if window['start'] in packet.replaced_copies():
                prior = packet.replaced_copies()[window['start']]
                self.assertEqual((prior['end'], prior['target_body_sha256']), (window['end'], window['target_body_sha256']))
                expected['prior_candidate'] = prior
            while window != expected and isinstance(window.get("prior_candidate"), dict):
                for k in ("id", "start", "end", "component", "target_body_sha256"):
                    self.assertEqual(window[k], expected[k])
                self.assertEqual(window.get("dependency"), expected.get("dependency"))
                window = window["prior_candidate"]
            self.assertEqual(window, expected)
            path, key = window['relocations']['pointer'][0], window['relocations']['pointer'][1]
            self.assertEqual(self.document[path][key]['source_offset'], window['source']['offset'])

    def test_copies_with_other_callees_are_not_registered(self):
        other = packet.other_callees(self.records)
        self.assertGreater(len(other), 0)
        self.assertFalse(other & {w['start'] for w in self.windows})
        # The audit of the first record judged many of the same pairs of copies.
        table = json.loads((ROOT / 'research/work-items/RE-005-node115-reuse-callee-audit/table.json').read_text(encoding='utf-8'))
        first, shared = packet.canonicals(self.records), 0
        for row in table['rows']:
            start = int(row['start'], 16)
            if row['packet'] == PACKET.name and start in first and first[start]['start'] == int(row['canonical'], 16):
                self.assertEqual(row['verdict'] in table['fail'], start in other, row['start'])
                shared += 1
        self.assertGreater(shared, 500)

    def test_library_generics_are_not_called_first_party(self):
        by_start = {r['start']: r for r in self.records}
        reached = packet.reached(self.image, self.records)
        restore = exchange_lead_restore()
        for window in restore(self.windows):
            record = by_start[window['start']]
            if packet.own(record['symbol']):
                default = 'foundation' if packet.l1map(record['symbol']) else 'action-wire'
                component = REVIEWED_OWNERS.get(window['start'], (default, ''))[0]
                self.assertEqual((window['component'], 'dependency' in window), (component, False))
                continue
            self.assertEqual(window['dependency'], 'vendored-crates')
            tied = packet.types(record) or record['start'] in reached
            self.assertEqual(window['component'], 'action-wire' if tied else 'foundation')


if __name__ == '__main__':
    unittest.main()
