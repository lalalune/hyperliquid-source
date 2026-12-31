"""Offline replay of the #115 `Action` serializer matches."""
import copy
import importlib.util
import json
from pathlib import Path
import re
import runpy
import unittest

ROOT = Path(__file__).resolve().parents[1]
before = runpy.run_path(str(ROOT / 'research/work-items/RE-001-node115-four-list-owner-moves/owner_moves.py'))['before']  # owners of that packet's rows before it moved them
PACKET = ROOT / 'research/work-items/RE-010-alt-action-serializers'
spec = importlib.util.spec_from_file_location('alt_action_serializers', PACKET / 'rebuild.py')
packet = importlib.util.module_from_spec(spec)
spec.loader.exec_module(packet)


# Arrays of variant names that the target's own Deserialize code refers to, by module and enum.
VARIANTS = {
    'deploy': {'Hip3StarSubDeployerVariant': 0x644d2a0, 'Hip3StarProxyOperation': 0x643fb88,
        'Hip3StarOperation': 0x643f8d8, 'Hip3DeployAction': 0x643ef28, 'SpotDeployAction': 0x643f048,
        'FinalizeEvmContractInput': 0x6440268, 'Aqav2Role': 0x6443ac0},
    'lib': {'Action': 0x644cc40},
    'outcome': {'HintKind': 0x6432c68, 'UnvalidatedTemplateRole': 0x643ff78, 'SubDeployerVariant':
        0x643ae90, 'OutcomeDeployOperation': 0x643fe38},
    'types': {'Chain': 0x63f8748, 'BoleOperation': 0x6437378, 'GovChoice': 0x642f0c0, 'GovCategory':
        0x642f1a0, 'AddressEncoding': 0x642f470, 'Tif': 0x6432898, 'Tpsl': 0x642ee40, 'OrderTypeWire':
        0x6432968, 'GroupingSerde': 0x642edd0, 'LiquidateRequest': 0x6432bb8, 'EthEventKind': 0x643e050,
        'RetracementWire': 0x6440008},
    'user': {'UserOutcomeAction': 0x643fa38, 'CSignerAction': 0x6446450,
        'ActivateOutcomeDeployerAction': 0x6437430, 'SpotUserAction': 0x644d460},
    'validator': {'NodeIp': 0x6437308, 'CValidatorAction': 0x643eef8},
    'vote_global': {'GasAuctionName': 0x643eea8, 'GasAuctionChange': 0x643f188, 'SignatureTrackerName':
        0x643faf8, 'Hip3BackstopLiquidatorMode': 0x644d230, 'ReferenceOracleMode': 0x643aef0, 'Side':
        0x643e0e0, 'MarginMode': 0x643e188, 'SetUsdcEvmContract': 0x643f948,
        'Hip3CrossMarginTradingMode': 0x644d270, 'GossipPriorityGasAuctionChange': 0x643f188,
        'SetGossipPriority': 0x643f928, 'ValidatorL1VoteAction': 0x64400b8, 'Counter': 0x643e128,
        'Mode': 0x643eda8, 'SetBole': 0x643e4a8, 'VoteGlobalAction': 0x643f1a8},
}


class ActionSerializers(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.image = packet.Image(packet.NODE.read_bytes())
        cls.records = json.loads((PACKET / 'comparison.json').read_text())['records']
        cls.data = (PACKET / 'bodies.bin').read_bytes()

    def rejects(self, records, data, message):
        with self.assertRaisesRegex(ValueError, message):
            packet.measure(self.image, records, data)

    def record(self, test):
        return copy.deepcopy(next(r for r in self.records if test(r)))

    def test_every_record_replays(self):
        total = packet.measure(self.image, self.records, self.data)
        self.assertEqual(total['functions'], len(self.records))
        self.assertGreater(total['checked_operands'], 1000)

    def test_buffered_order_asset_callers(self):
        # A five-byte prefix also passes each parent's eight literal checks.
        spec = importlib.util.spec_from_file_location('order_wire_links', PACKET / 'order-wire/check.py')
        links = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(links)
        links.native(self.image)

    def test_corrected_build_and_historical_archive_are_independently_bound(self):
        archive = (PACKET / 'comparison.json').read_bytes()
        delta = (PACKET / 'order-wire/delta.json.gz').read_bytes()
        inputs = (archive, self.data, delta)
        text, data = packet.build_projection(*inputs)
        rows = json.loads(text)['records']
        self.assertEqual(packet.measure(self.image, rows, data)['functions'], 4169)
        self.assertTrue(data.startswith(self.data))
        self.assertTrue({0x45a5a50, 0x45a76f0, 0x4fef040, 0x4ff0e80} <= {r['start'] for r in rows})
        for i, original in enumerate(inputs):
            bad = list(inputs)
            bad[i] = original[:-1] + bytes([original[-1] ^ 1])
            with self.subTest(input=i), self.assertRaisesRegex(ValueError, 'evidence differs'):
                packet.build_projection(*bad)
        for changed in ((archive.decode(), self.data), (text + ' ', data), (text, data[:-1])):
            with self.assertRaisesRegex(ValueError, 'corrected evidence differs'):
                packet.require_corrected(*changed)
        # The 14th build restores the seven separate-unit SpotDeployAction copies from the archive, unchanged.
        restored = json.loads(packet.restore_separate_unit(text, archive))['records']
        self.assertEqual(packet.measure(self.image, restored, data)['functions'], 4176)
        self.assertEqual({r['start'] for r in restored} - {r['start'] for r in rows}, set(packet.RESTORED))
        with self.assertRaisesRegex(ValueError, 'restored copies already present'):
            packet.restore_separate_unit(packet.restore_separate_unit(text, archive), archive)
        short = json.loads(archive)
        short['records'] = [r for r in short['records'] if r['start'] != packet.RESTORED[0]]
        with self.assertRaisesRegex(ValueError, 'restored evidence differs'):
            packet.restore_separate_unit(text, json.dumps(short, sort_keys=True))

    def test_cancel_symbol_ties_use_dispatch_name_and_collection_stride(self):
        # The selected source spelling can flip even when the 480-byte body is identical.
        for site, writer, size, call, collection, stride in (
            (0x2bcf541, 0x25e2390, 480, 135, 0x2276da0, 20),
            (0x2bcfa2e, 0x25e58e0, 480, 135, 0x2273f30, 16),
            (0x36b25d1, 0x46c9b70, 480, 135, 0x419bf60, 20),
            (0x36b4f51, 0x46c9950, 533, 175, 0x419faa0, 20),
            (0x36b543e, 0x3c25890, 548, 190, 0x41a4110, 16),
        ):
            with self.subTest(writer=hex(writer)):
                name = b'cancelByCloid' if stride == 20 else b'cancel'
                lea = site - 34
                self.assertEqual(self.image.at(lea, 3), bytes.fromhex('488d05'))
                self.assertEqual(self.image.at(self.image.operand(lea, 3), len(name)), name)
                self.assertEqual(self.image.at(lea + 12, 9),
                                 bytes.fromhex('48c7442440') + len(name).to_bytes(4, 'little'))
                self.assertEqual(self.image.ends[writer], writer + size)
                self.assertEqual(self.image.ends[collection], collection + 935)
                for src, dst in ((site, writer), (writer + call, collection)):
                    self.assertEqual(self.image.at(src, 1), b'\xe8')
                    self.assertEqual(self.image.operand(src, 1), dst)
                self.assertEqual(self.image.at(collection + 316, 4), bytes.fromhex('4983c4') + bytes([stride]))
                self.assertEqual(self.image.at(collection + 643, 4), bytes.fromhex('4983c6') + bytes([stride]))

    def test_changed_code_and_bounds_are_rejected(self):
        for record in self.records[::25]:
            at = record['source_offset']
            changed = self.data[:at] + bytes([self.data[at] ^ 1]) + self.data[at + 1:]
            self.rejects([record], changed, 'source body')
            forged = dict(record, source_body_sha256=packet.digest(changed[at:at + record['end'] - record['start']]))
            self.rejects([forged], changed, 'differs')
            self.rejects([dict(record, end=record['end'] - 1)], self.data, 'not a whole function')

    def test_enum_order_is_the_targets(self):
        section = next(s for s in self.image.sections if s['name'] == '.rela.dyn')
        table = self.image.data[section['offset']:section['offset'] + section['size']]
        text = {at: value for at, _, value in packet.rows(table)}
        for module, enums in VARIANTS.items():
            source = (ROOT / f'src/node115-alt-trading-action-serialize/src/{module}.rs').read_text()
            for name, start in enums.items():
                pattern = rf'^( *)((?:#\[[^\n]*\]\n *)+)pub enum {name} {{\n(.*?)\n\1}}'
                indent, attributes, body = re.search(pattern, source, re.S | re.M).groups()
                body = re.sub(f'^{indent}', '', body, flags=re.M)
                camel = 'rename_all = "camelCase"' in attributes
                ours = []
                for above, variant in re.findall(r'((?:^    #\[.*\]\n)*)^    (\w+)', body, re.M):
                    renamed = re.search(r'rename = "(.*?)"', above)
                    ours.append(renamed[1] if renamed else variant[0].lower() + variant[1:] if camel else variant)
                names = [self.image.at(text[at], int.from_bytes(self.image.at(at + 8, 8), 'little')).decode()
                         for at in range(start, start + 16 * len(ours), 16)]
                self.assertEqual(ours, names, name)

    def test_other_literal_or_jump_table_is_rejected(self):
        for kind in ('bytes', 'table'):
            record = self.record(lambda r: any(w[0] == kind for w in r['refers']))
            what = next(w for w in record['refers'] if w[0] == kind)
            what[1] = '78' + what[1][2:] if kind == 'bytes' else what[1][::-1]
            self.rejects([record], self.data, 'refers to something else')

    def test_same_code_with_other_keys_is_not_matched(self):
        # These four functions equal the source of `Cancel {a, o}` outside relocations but
        # write other keys, so a comparison that ignores operands would accept them as `Cancel`.
        cancel = [r for r in self.records if '..types..Cancel$GT$' in r['symbol']]
        starts = {r['start'] for r in cancel}
        for start in (0x53af860, 0x518f830, 0x28e6ed0, 0x23ff8e0):
            record = next(dict(r) for r in cancel if r['end'] - r['start'] == 573)
            self.assertNotIn(start, starts)
            fields = list(zip(record['relocations'], record['refers']))
            body = self.data[record['source_offset']:record['source_offset'] + 573]
            self.assertTrue(packet.compare(body, self.image.body(start), record['relocations'])['relocation_qualified'])
            self.assertIn(False, [packet.refers(self.image, start, f['offset'], w) for f, w in fields])

    def test_order_wire_asset_newtype_serializers(self):
        # Buffered Content writers keep the Asset newtype around the order asset.
        expected = {0x28926d0: 1048, 0x3be3a60: 1059, 0x51789b0: 1050}
        for start, raw_equal in expected.items():
            record = self.record(lambda r, start=start: r['start'] == start)
            self.assertEqual(record['end'] - start, 1197)
            self.assertIn("types..Order$GT$9serialize", record["symbol"])
            measured = packet.measure(self.image, [record], self.data)
            self.assertEqual(measured['functions'], 1)
            self.assertEqual(measured['bytes'], 1197)
            self.assertEqual(measured['raw_equal'], raw_equal)
            self.assertEqual(len(record['relocations']), 38)
            self.assertEqual(measured['checked_operands'], 8)

    def test_library_generic_needs_enough_code(self):
        record = self.record(lambda r: r['basis'] == 'code')
        fields = list(zip(record['relocations'], record['refers']))
        self.assertIsNone(packet.evidence(record['symbol'], 4 * len(fields) + 127, fields))
        self.assertIsNone(packet.evidence(packet.CRATE, 10_000, fields))

    def test_registered_windows_come_from_records(self):
        shard = before(json.loads(packet.SHARD.read_text())['windows'])
        mine = [w for w in shard if w['source']['path'].startswith(packet.REL + '/')]
        called = packet.action_called(self.image, self.records)
        again, other = packet.reused(self.records), packet.reuse_withdrawn(self.records)[1]
        differs = packet.callee_identity()[1]
        want = {r['start']: packet.window(i, r, self.image, called, again, other, differs)
                for i, r in enumerate(self.records)}
        self.assertGreater(len(mine), 0)
        for window in mine:
            self.assertEqual(window, want[window['start']])

    def test_library_generics_without_action_caller_are_neutral(self):
        called = packet.action_called(self.image, self.records)
        shard = before(json.loads(packet.SHARD.read_text())['windows'])
        by_start = {r['start']: r for r in self.records}
        for w in shard:
            if not w['source']['path'].startswith(packet.REL + '/'):
                continue
            r = by_start[w['start']]
            if packet.own(r['symbol']):
                self.assertEqual(w['component'], packet.own_component(r['symbol']))
                self.assertNotIn('dependency', w)
                continue
            self.assertEqual(w['dependency'], 'vendored-crates', w['id'])
            if w['start'] in called:
                self.assertEqual(w['component'], 'action-wire')
            else:
                self.assertEqual(w['component'], 'foundation', w['id'])
                self.assertNotIn('Action', w['label'])

    def test_impl_serde_writers_are_never_registered_here(self):
        # hex.rs compiles to impl-serde's serialize_uint and serialize_raw. The eight target
        # serialize_uint copies cite z_vendor/impl-serde/src/serialize.rs:170:20. Other packets
        # hold them and the seven serialize_raw copies as vendored code.
        from tempfile import TemporaryDirectory
        from unittest import mock
        vendored = {r['start'] for r in self.records if r['symbol'].startswith(packet.VENDORED)}
        self.assertEqual(len(vendored), 15)
        shard = json.loads(packet.SHARD.read_text())['windows']
        self.assertFalse(vendored & {w['start'] for w in shard if w['source']['path'].startswith(packet.REL + '/')})
        # Even when no other packet holds them, a rewrite of the shard leaves them out.
        with TemporaryDirectory() as tmp:
            path = Path(tmp) / 'shard.json'
            path.write_text(json.dumps(dict(schema_version=1, windows=[]), sort_keys=True))
            with mock.patch.object(packet, 'SHARD', path), \
                    mock.patch.object(packet, 'load_registry', lambda root: dict(windows=[])):
                packet.register(self.image, self.records)
            added = {w['start'] for w in json.loads(path.read_text())['windows']}
        # Copies whose callees differ from their canonical (RE-005 reuse callee audit) stay out too, and so do
        # records whose #115 callee is identified as another function (RE-010-i3912-serializer-callee-identity).
        withdrawn = ((packet.reuse_withdrawn(self.records)[0] | packet.callee_identity()[0])
                     & set(r['start'] for r in self.records))
        self.assertGreater(len(withdrawn), 0)
        self.assertEqual(len(added), len(self.records) - len(vendored | withdrawn))
        self.assertFalse(added & vendored)
        self.assertFalse(added & withdrawn)


if __name__ == '__main__':
    unittest.main()
