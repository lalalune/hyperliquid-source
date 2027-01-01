"""Replay and negative controls for the RE-008-alt-*-decoders packets."""
import csv
import hashlib
import importlib.util
import json
import re
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.append(str(ROOT / 'tests'))
TOOL = ROOT / 'research/work-items/RE-008-alt-state-decoders'


def load(packet):
    spec = importlib.util.spec_from_file_location('alt_state_decoders_115', TOOL / 'census.py')
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    mod.HERE = packet
    return mod


class Packet:
    # The repository's pytest wildcard also finds this mixin. Only
    # concrete suites have a packet path and a census to verify.
    __test__ = False
    packet = None
    unsafe_crates = set()      # harness crates that do not forbid unsafe code

    def __init_subclass__(cls):
        super().__init_subclass__()
        cls.__test__ = True

    @classmethod
    def setUpClass(cls):
        cls.mod = load(cls.packet)
        cls.doc = cls.mod.verify()      # bytes, extents, digests and one flipped byte per window

    def test_manifest_and_safe_source(self):
        for line in (self.packet / 'MANIFEST.sha256').read_text().splitlines():
            digest, rel = line.split('  ', 1)
            self.assertEqual(hashlib.sha256((self.packet / rel).read_bytes()).hexdigest(), digest, rel)
        roots = [p for n in ('lib.rs', 'main.rs') for p in sorted(self.packet.glob(f'harness/*/src/{n}'))]
        self.assertTrue(roots)
        lax = {p.parent.parent.name for p in roots if '#![forbid(unsafe_code)]' not in p.read_text()}
        self.assertEqual(lax, self.unsafe_crates)

    def test_first_party_rows_name_their_record(self):
        plan = json.loads((self.packet / 'plan.json').read_text())
        own = [w for w in self.doc['windows'] if not w['dependency'] and w['component'] != 'foundation']
        self.assertTrue(own)
        target = None
        for w in own:
            named = [r for r in plan['records'] if r['type'] in w['symbol'] and r['component'] == w['component']]
            self.assertTrue(named)
            # hand-written visitors are named through their vtable, derived ones by constants
            kind = 'relocated-data' if any(r.get('visitor') for r in named) else 'constant'
            if not w['operands'].get(kind, 0):
                # no string constant of its own: an error helper it calls must spell the name
                target = target or self.mod.Target()
                rows = [(r['offset'], r['type'], None, r['addend']) for r in w['relocations']]
                texts = self.mod.helper_texts(target, (None, b'', rows), w['start'])
                self.assertTrue(any(n.encode() in x for r in named for n in r['names'] for x in texts), hex(w['start']))

    def test_attribution_needs_the_record_names(self):
        plan = {'crate': 'c', 'records': [{'type': 'R', 'component': 'staking', 'names': ['hot_user']}]}
        symbol = '<rmp_serde::decode::Deserializer<X>>::any_inner::<<c::R as serde_core::de::Deserialize>::deserialize::__Visitor>'
        self.assertEqual(self.mod.attribution(symbol, plan, [b'hot_user']), ('staking', None))
        self.assertEqual(self.mod.attribution(symbol, plan, [b'cold_user']), ('foundation', 'vendored-crates'))

    def test_registered_rows_equal_the_packet(self):
        import byte_progress
        prefix = json.loads((self.packet / 'plan.json').read_text())['prefix']
        # Compare under the owners the packet was built with (RE-001-node115-function-owners/moved-windows.tsv).
        sys.path.append(str(ROOT / 'research/work-items/RE-001-node115-function-owners'))
        from moved import restore
        from replaced_rows import ReplacedRows
        registry = byte_progress.load_registry(ROOT)
        rows = {w['start']: w for w in restore(registry['windows']) if w['id'].startswith(prefix)}
        # Later packets filled the operands of some of these windows, or compiled them again with the names of #115. Each such body
        # must pass the registry comparison; the row of this packet, which they keep, is then checked as before.
        chain = ReplacedRows(ROOT, registry)
        later = re.compile(r'research/work-items/(RE-001-node115-five-record-names|RE-\d+-[^/]*-relocation-fields)/placed\.bin')
        for start, row in rows.items():
            while later.fullmatch(row['source']['path']):
                chain.compare(row)
                row, = restore([row['prior_candidate']])
            rows[start] = row
        # Nine Epoch visitors were reassigned after the build when their
        # native record names identified StakingLink or PublisherVisorVersionReport.
        with (ROOT / 'research/work-items/RE-002-node115-data-objects/relabels.tsv').open() as table:
            changes = {r['window']: r for r in csv.DictReader(table, delimiter='\t')
                       if r['window'].startswith(prefix) and r['old_dependency'] != r['dependency']}
        for w in self.doc['windows']:
            row = rows.get(w['start'])
            if row is not None and row['source']['path'].startswith(self.packet.relative_to(ROOT).as_posix()):
                self.assertEqual((row['end'], row['source']['body_sha256']), (w['end'], w['body_sha256']))
                change = changes.pop(row['id'], None)
                if change:
                    self.assertEqual(int(change['address'], 16), w['start'])
                    self.assertEqual((row['component'], row.get('dependency')),
                                     (change['component'], change['dependency'] or None))
                    self.assertEqual((change['old_component'], change['old_dependency']),
                                     (w['component'], w['dependency']))
                else:
                    self.assertIn(row.get('dependency'), {w['dependency']} | moved_to_serde(w))
        self.assertFalse(changes)


def moved_to_serde(w):
    """serde impls for core and alloc types, such as Option, Vec, VecDeque and BTreeSet, are serde code.

    census.py tags them by the crate of the type; the registry later moved them to the vendored-crates dependency.
    """
    return {'vendored-crates'} if ' as serde_core::de::' in w['symbol'] else set()


class StateDecoders(Packet, unittest.TestCase):
    packet = TOOL


class StakingDecoders(Packet, unittest.TestCase):
    packet = ROOT / 'research/work-items/RE-008-alt-staking-decoders'


class VoteTrackers(Packet, unittest.TestCase):
    packet = ROOT / 'research/work-items/RE-008-alt-vote-trackers'


class EvmDecoders(Packet, unittest.TestCase):
    packet = ROOT / 'research/work-items/RE-011-alt-evm-decoders'
    unsafe_crates = {'p'}


class EpochRecords(Packet, unittest.TestCase):
    packet = ROOT / 'research/work-items/RE-008-alt-epoch-records'


class BridgeRecords(Packet, unittest.TestCase):
    packet = ROOT / 'research/work-items/RE-008-alt-bridge-records'


class GlobalVotes(Packet, unittest.TestCase):
    packet = ROOT / 'research/work-items/RE-008-alt-global-votes'

    def test_error_helper_names_the_reader(self):
        target = self.mod.Target()
        code = target.read(0x1c4d220, 6823)
        calls = [(i + 1, 4, None, 0) for i in range(len(code) - 5) if code[i] == 0xe8]
        texts = self.mod.helper_texts(target, (None, code, calls), 0x1c4d220)
        self.assertTrue(texts)
        self.assertTrue(all(x.startswith(b'struct variant VoteGlobalAction::ModifyReferrer') for x in texts))
        # the same call sites read at another address find no such text
        self.assertFalse([x for x in self.mod.helper_texts(target, (None, code, calls), 0x1ab2bc0)
                          if b'ModifyReferrer' in x])


class ExchangeBookRecords(Packet, unittest.TestCase):
    packet = ROOT / 'research/work-items/RE-008-alt-exchange-book-records'


class ExchangeBookRmp(Packet, unittest.TestCase):
    packet = ROOT / 'research/work-items/RE-008-alt-exchange-book-rmp'

    def test_first_party_rows_name_their_record(self):
        # All windows in this follow-up packet are rmp_serde/dependency or foundation instantiations.
        self.assertTrue(all(w["dependency"] or w["component"] == "foundation" for w in self.doc["windows"]))

    def test_v0_short_disambiguator_stripped(self):
        out = self.mod.demangle(["_RNvMs6_NtCs47f5390e286b2be_9rmp_serde6decodeNtB4_12Deserializer"])
        self.assertNotIn("[", out[0])


class ExchangeBookMulti(Packet, unittest.TestCase):
    packet = ROOT / 'research/work-items/RE-008-alt-exchange-book-multi'

    def test_first_party_rows_name_their_record(self):
        self.assertTrue(all(w["dependency"] or w["component"] == "foundation" for w in self.doc["windows"]))


class TopStateTrackers(Packet, unittest.TestCase):
    packet = ROOT / 'research/work-items/RE-008-alt-top-state-trackers'


class VaultOracleMeta(Packet, unittest.TestCase):
    packet = ROOT / 'research/work-items/RE-008-alt-vault-oracle-meta'


class OracleHip3Template(Packet, unittest.TestCase):
    packet = ROOT / 'research/work-items/RE-008-alt-oracle-hip3-template'



class StateRmpReaders(Packet, unittest.TestCase):
    packet = ROOT / 'research/work-items/RE-001-node115-state-rmp-readers'


class StateJsonReaders(Packet, unittest.TestCase):
    packet = ROOT / 'research/work-items/RE-001-node115-state-json-readers'


class EvmJsonReaders(Packet, unittest.TestCase):
    packet = ROOT / 'research/work-items/RE-011-node115-evm-json-readers'
    unsafe_crates = {'p'}


class SpotEvmOutcome(Packet, unittest.TestCase):
    packet = ROOT / 'research/work-items/RE-008-alt-spot-evm-outcome'
    unsafe_crates = {'b'}  # b/src/main.rs holds the zero-C _rjem_* GlobalAlloc shim; l and u enforce #![forbid(unsafe_code)]


class WalkedMapDecoders(Packet, unittest.TestCase):
    packet = ROOT / 'research/work-items/RE-008-alt-walked-map-decoders'
    unsafe_crates = {'b'}

    def test_only_selected_functions_are_windows(self):
        select = json.loads((self.packet / 'plan.json').read_text())['select']
        named = {int(a, 16): name for name, rows in select.items() for a in rows}
        for w in self.doc['windows']:
            self.assertIn(named[w['start']], w['symbol'])
        self.assertEqual({named[w['start']] for w in self.doc['windows']}, {'TwapTracker', 'LocusMisc'})


class OrderTupleDecoders(Packet, unittest.TestCase):
    packet = ROOT / 'research/work-items/RE-008-alt-order-tuple-decoders'
    unsafe_crates = {'b'}

    def test_first_party_rows_name_their_record(self):
        '''Every window is serde tuple code instantiated by rmp_serde: a dependency, not first-party.'''
        self.assertEqual({(w['component'], w['dependency']) for w in self.doc['windows']},
                         {('foundation', 'vendored-crates')})

    def test_only_selected_functions_are_windows(self):
        select = json.loads((self.packet / 'plan.json').read_text())['select']
        named = {int(a, 16): name.split(", ")[1].rstrip(")") for name, rows in select.items() for a in rows}
        self.assertEqual(set(named), {w['start'] for w in self.doc['windows']})
        for w in self.doc['windows']:
            self.assertIn('TupleVisitor<alt_state_decode::Oid, alt_state_decode::book::' + named[w['start']], w['symbol'])


class BookUserStateDecoders(Packet, unittest.TestCase):
    packet = ROOT / 'research/work-items/RE-008-alt-book-user-state-decoders'
    unsafe_crates = {'b'}

    def test_components(self):
        """UserStateSerde readers name their record (orderbook); the (User, BookUserState) rows are serde tuple code."""
        got = {}
        for w in self.doc['windows']:
            got.setdefault((w['component'], w['dependency']), set()).add(w['start'])
        self.assertEqual(set(got), {('orderbook', None), ('foundation', 'vendored-crates')})
        self.assertEqual(len(got[('orderbook', None)]), 6)

    def test_only_selected_functions_are_windows(self):
        select = json.loads((self.packet / 'plan.json').read_text())['select']
        named = {int(a, 16): name for name, rows in select.items() for a in rows}
        self.assertEqual(set(named), {w['start'] for w in self.doc['windows']})
        for w in self.doc['windows']:
            if named[w['start']] == 'UserStateSerde':
                self.assertIn('alt_state_decode::book::UserStateSerde', w['symbol'])
                self.assertEqual(w['component'], 'orderbook')
            else:
                self.assertIn('TupleVisitor<alt_state_decode::User, alt_state_decode::book::BookUserState', w['symbol'])


class EvmUserStateRows(Packet, unittest.TestCase):
    packet = ROOT / 'research/work-items/RE-008-alt-evm-user-state-rows'
    unsafe_crates = {'b'}

    def test_first_party_rows_name_their_record(self):
        """Every window is serde tuple code instantiated by rmp_serde: a dependency, not first-party."""
        self.assertEqual({(w['component'], w['dependency']) for w in self.doc['windows']},
                         {('foundation', 'vendored-crates')})

    def test_only_selected_functions_are_windows(self):
        select = json.loads((self.packet / 'plan.json').read_text())['select']
        named = {int(a, 16) for rows in select.values() for a in rows}
        self.assertEqual(named, {w['start'] for w in self.doc['windows']})
        for w in self.doc['windows']:
            self.assertIn('TupleVisitor<alt_state_decode::User, alt_state_decode::book::EvmUserState>', w['symbol'])


class UserStateRows(Packet, unittest.TestCase):
    packet = ROOT / 'research/work-items/RE-008-alt-user-state-rows'
    unsafe_crates = {'b'}

    def test_first_party_rows_name_their_record(self):
        """The UserState readers are foundation code that spells its record; the rest are dependency code."""
        own = [w for w in self.doc['windows'] if not w['dependency']]
        self.assertEqual(len(own), 3)
        for w in own:
            self.assertEqual(w['component'], 'foundation')
            self.assertIn('alt_state_decode::book::LocusUserState as serde_core::de::Deserialize', w['symbol'])
        self.assertEqual({w['dependency'] for w in self.doc['windows']}, {None, 'vendored-crates'})

    def test_only_selected_functions_are_windows(self):
        select = json.loads((self.packet / 'plan.json').read_text())['select']
        named = {int(a, 16) for rows in select.values() for a in rows}
        self.assertEqual(named, {w['start'] for w in self.doc['windows']})
        for w in self.doc['windows']:
            self.assertTrue(any(n in w['symbol'] for n in ('LocusUserState', 'StarRestriction', 'SubDeployerVariant')), w['symbol'])


class TokenInfoReaders(Packet, unittest.TestCase):
    packet = ROOT / 'research/work-items/RE-008-alt-token-info-decoders'
    unsafe_crates = {'b'}

    def test_only_selected_functions_are_windows(self):
        select = json.loads((self.packet / 'plan.json').read_text())['select']
        named = {int(a, 16) for rows in select.values() for a in rows}
        self.assertEqual(named, {w['start'] for w in self.doc['windows']})
        for w in self.doc['windows']:
            self.assertEqual((w['component'], w['dependency']), ('assets', None))
            self.assertIn('alt_state_decode::trackers::TokenInfo as serde_core::de::Deserialize', w['symbol'])

    def test_frozen_users_is_an_option(self):
        src = (self.packet / 'harness/l/src/trackers.rs').read_text()
        body = src[src.index('pub struct TokenInfo {'):]
        body = body[:body.index('}')]
        self.assertIn('pub frozen_users: Option<BTreeSet<User>>,', body)
        self.assertEqual(body.count('serde(default)'), 1)


class PairContexts(Packet, unittest.TestCase):
    packet = ROOT / 'research/work-items/RE-008-alt-pair-contexts'
    unsafe_crates = {'b'}  # the _rjem_* GlobalAlloc shim of RE-008-alt-spot-evm-outcome


if __name__ == '__main__':
    unittest.main()


class L1MapHintedRows(Packet, unittest.TestCase):
    packet = ROOT / 'research/work-items/RE-001-node115-l1map-hinted-rows'
    unsafe_crates = {'b'}      # the inherited driver declares the allocator shim

    def test_first_party_rows_name_their_record(self):
        for w in self.doc['windows']:
            self.assertTrue(w['dependency'] or (w['component'] == 'foundation' and 'L1Map<' in w['symbol']), hex(w['start']))

    def test_helper_is_the_only_source_change(self):
        base = (ROOT / 'research/work-items/RE-008-alt-spot-evm-outcome/harness/l/src/lib.rs').read_text()
        here = (self.packet / 'harness/l/src/lib.rs').read_text()
        self.assertIn('pub mod row_buffer', here)
        self.assertEqual(here.count('row_buffer::with_hint::<(K, V)>(a.size_hint())'), 2)
        self.assertNotIn('row_buffer', base)
