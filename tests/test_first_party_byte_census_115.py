"""Independent verification and negative controls for first-party node #115 byte census."""
import importlib.util
import json
import struct
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tools'))
import byte_progress  # noqa: E402
from replaced_rows import ReplacedRows  # noqa: E402

_SPEC = importlib.util.spec_from_file_location(
    'fp_byte_census_115',
    ROOT / 'research/work-items/RE-001-node115-first-party-byte-census/census.py',
)
fp_census = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(fp_census)



def layout_input(name):
    # The removal and drop reports used the pre-demotion implementation.
    # Keep checking the exact compiler input pinned by those reports.
    if name == 'src/node115-base/src/l1_map.rs':
        return ROOT / 'research/work-items/RE-001-node115-l1map-pairs/inputs/l1_map.rs'
    return ROOT / name


class FirstPartyByteCensus115Tests(unittest.TestCase):
    def test_committed_packet_verifies_against_authenticated_node115(self):
        result = fp_census.verify_committed(ROOT, rebuild=False)
        totals = result['totals']
        self.assertEqual(totals['windows'], 1008)
        self.assertEqual(totals['relocation_qualified_windows'], 1008)
        self.assertEqual(totals['components'], 23)
        self.assertEqual(totals['bytes'], 138449)
        self.assertEqual(totals['raw_equal_windows'], 6)

    def test_registry_registers_first_party_windows_separately_from_dependencies(self):
        components = json.loads((ROOT / 'research/components.json').read_text(encoding='utf-8'))['components']
        coverage = byte_progress.load_coverage(ROOT, 'research/byte-windows.json', components)
        fp_rows = [r for r in coverage['windows'] if 'dependency' not in r]
        dep_rows = [r for r in coverage['windows'] if 'dependency' in r]
        self.assertGreaterEqual(len(fp_rows), 5345)
        registry = byte_progress.load_registry(ROOT)
        live, chain = {w['id']: w for w in registry['windows']}, ReplacedRows(ROOT, registry)
        first_party = {r['id'] for r in fp_rows}

        def pinned(table, component=None):
            # Relocation packets fill fields of a row later. The pinned count must be that of
            # the row or of one it replaced, with every newer row equal outside its relocations.
            for ident, (start, size, raw) in table.items():
                w = live[ident]
                self.assertIn(ident, first_party)
                self.assertEqual((w['start'], w['end'] - w['start']), (start, size))
                self.assertIn(component, (None, w['component']))
                chain.pinned(w, lambda old: chain.compare(old)['raw_equal_bytes'] == raw)

        risk = {
            'node115-risk-first-tier-38b4e20': (0x38b4e20, 346, 330),
            'node115-risk-oracle-notional-4485840': (0x4485840, 351, 341),
            'node115-risk-margin-resolver-3c43150': (0x3c43150, 420, 381),
            'node115-risk-position-summary-448b800': (0x448b800, 359, 326),
        }
        pinned(risk)
        # RE-015-node115-constants-lazy-selectors (#3909): two raw-equal FDEs.
        constants = {
            'node115-constants-scheduled-factor-15474d0': (0x15474d0, 89, 89),
            'node115-constants-scratch-name-pair-1568d80': (0x1568d80, 86, 86),
        }
        pinned(constants)
        orderbook = ROOT / 'research/work-items/RE-006-node115-orderbook-fde-rebuild/windows.json'
        rebuilt_ids = {w['id'] for w in json.loads(orderbook.read_text(encoding='utf-8'))['windows']}
        for packet in ('RE-011-node115-evm-scaled-precompile-selector-identity',
                       'RE-007-node115-risk-spot-balance-guards',
                       'RE-011-node115-evm-rpc-field-identifier-expecting-identity'):
            records = ROOT / 'research/work-items' / packet / 'records.json'
            rebuilt_ids.update(w['id'] for w in json.loads(records.read_text(encoding='utf-8'))['records'])
        assets = ROOT / 'research/work-items/RE-004-i3908-spot-meta-and-px-diff/windows.json'
        rebuilt_ids.update(w['id'] for w in json.loads(assets.read_text(encoding='utf-8'))['windows'])
        staking = ROOT / 'research/work-items/RE-008-node115-staking-state-field-visitors/windows.json'
        rebuilt_ids.update(w['id'] for w in json.loads(staking.read_text(encoding='utf-8'))['records'])
        for batch in (1, 2, 3, 4, 5, 6):
            vaults = ROOT / f'research/work-items/RE-007-node115-vaults-identity-batch-{batch}/windows.json'
            rebuilt_ids.update(w['id'] for w in json.loads(vaults.read_text(encoding='utf-8'))['windows'])
        # The 811-byte method is implemented by the local RegistryKey type.
        ep, = [r for r in fp_rows if r['id'] == 'node115-tcp-reports-4781f10']
        self.assertEqual((ep['component'], ep['bytes'], ep['raw_equal']), ('transport', 811, True))
        self.assertEqual(ep['prior_candidate']['dependency'], 'vendored-crates')
        self.assertEqual(ep['prior_candidate']['source']['length'], 881)
        endpoint, = [r for r in json.loads((ROOT / ep['evidence']).read_bytes())['records']
                     if r['id'] == ep['id']]
        self.assertIn('net_utils..tcp..asynchronous..RegistryKey', endpoint['symbol'])
        self.assertEqual(endpoint['sha256'], ep['target_body_sha256'])
        rebuilt_ids.add(ep['id'])
        rebuilt_ids.update(risk)
        rebuilt_ids.update(constants)
        collector, = [r for r in fp_rows if r['id'] == 'node115-fp-action-wire-recovery-3713300']
        self.assertEqual((collector['start'], collector['bytes']), (0x3713300, 547))
        self.assertGreaterEqual(collector['raw_equal_bytes'], 507)
        self.assertEqual(collector['raw_equal_bytes'], collector['non_relocation_bytes'])
        # The relocation waves register the placed bodies; the unplaced one is below them.
        while 'RE-010-i3912-recovery-collector-match' not in collector['evidence']:
            collector = collector['prior_candidate']
        # Wave 1 filled eight fields from target-derived anchors. Only the
        # unplaced compiler body with all ten relocations is credited now.
        home = ROOT / 'research/work-items/RE-010-i3912-recovery-collector-match'
        self.assertEqual(ROOT / collector['source']['path'], home / 'rebuilt.hex')
        self.assertEqual(collector['source']['offset'], 0)
        self.assertEqual(ROOT / collector['evidence'], home / 'records.json')
        body = bytes.fromhex((home / 'rebuilt.hex').read_text(encoding='utf-8'))
        packed = json.loads((home / 'records.json').read_bytes())
        typed, = json.loads((home / 'typed-expiry/records.json').read_bytes())['records']
        self.assertEqual(byte_progress.digest(body), collector['source']['body_sha256'])
        for record in (packed, typed):
            self.assertEqual(record['source_body_sha256'], collector['source']['body_sha256'])
            self.assertEqual(record['target_body_sha256'], collector['target_body_sha256'])
            self.assertEqual(record['source_lsda_hex'], packed['target_lsda_hex'])
        fields = packed['relocations']
        self.assertEqual([f['destination'] for f in fields], typed['destinations'])
        self.assertEqual(len(fields), 10)
        for f, other in zip(fields, typed['relocations'], strict=True):
            self.assertEqual(body[f['offset']:f['offset']+4], bytes(4))
            for k in ('offset', 'kind', 'addend'):
                self.assertEqual(f[k], other[k])
        prior = collector['prior_candidate']
        self.assertEqual(prior['source']['length'], 529)
        self.assertEqual(prior['comparison_mode'], 'extent-mismatch')
        # Issue #3920, RE-007 identity batches 1–3. Pin the DEX IDs,
        # complete FDE lengths and raw agreement separately from dependency rows.
        dex = {
            'node115-fp-dexreg-user-state-scan-2c774c0': (0x2c774c0, 384, 338),
            'node115-fp-dexreg-user-state-scan-560f890': (0x560f890, 384, 348),
            'node115-i3920-hip3-field-2ce6f90': (0x2ce6f90, 197, 194),
            'node115-i3920-hip3-field-44f8ed0': (0x44f8ed0, 197, 193),
            'node115-i3920-hip3-field-56746c0': (0x56746c0, 197, 193),
            'node115-i3920-hip3-field-2cea920': (0x2cea920, 252, 244),
            'node115-i3920-hip3-field-44fbf10': (0x44fbf10, 252, 244),
            'node115-i3920-hip3-field-2ce96a0': (0x2ce96a0, 415, 411),
            'node115-i3920-hip3-field-44f7950': (0x44f7950, 415, 411),
            'node115-i3920-hip3-field-5676d60': (0x5676d60, 415, 411),
            'node115-i3920-symbol-446aef0': (0x446aef0, 120, 113),
        }
        pinned(dex, 'dex-registry')
        rebuilt_ids.update(dex)
        bridge = ROOT / 'research/work-items/RE-001-i3917-bridge-abi-and-state-serialize/records.json'
        rebuilt_ids.update(w['id'] for w in json.loads(bridge.read_text(encoding='utf-8'))['records']
                           if not w.get('dependency'))
        for ident, batch, address, length, input_key in (
            ('node115-i3917-bridge-withdraw-44d83f0', 2, 0x44d83f0, 403, 'input_sha256'),
            ('node115-i3917-bridge-agent-4526e40', 3, 0x4526e40, 696, 'object_body_sha256'),
        ):
            row, = [r for r in fp_rows if r['id'] == ident]
            packet = f'research/work-items/RE-011-node115-bridge-identity-batch-{batch}/records.json'
            self.assertEqual((row['component'], row['start'], row['bytes'], row['raw_equal_bytes']),
                             ('bridge', address, length, length))
            self.assertEqual(row['evidence'], packet)
            record = json.loads((ROOT / packet).read_bytes())
            self.assertEqual((record['start'], record['end']), (address, address + length))
            self.assertEqual(record['placed_sha256'], row['target_body_sha256'])
            self.assertEqual(record[input_key], row['prior_candidate']['source']['body_sha256'])
            rebuilt_ids.add(ident)
        self.assertLessEqual(rebuilt_ids, {r['id'] for r in fp_rows})
        map_packet = ROOT / 'research/work-items/RE-012-node115-wave20-fp-base-node-forks-census/windows.json'
        map_ids = {w['id'] for w in json.loads(map_packet.read_text(encoding='utf-8'))['windows']}
        self.assertLessEqual(map_ids, {r['id'] for r in fp_rows})
        # Check each documented partial comparison. Every other first-party
        # window must qualify.
        greeting, = [r for r in fp_rows if r['start'] == 0x2ce1590]
        ip_failures = {
            0x47710e0: ('ip-semaphore-constructor', 1402, 1196, 48),
            0x4774c50: ('lock-site-wrapper', 603, 504, 16),
        }
        for address, (packet, size, equal, residual) in ip_failures.items():
            row, = [r for r in fp_rows if r['start'] == address]
            self.assertEqual(row['component'], 'transport')
            if row['relocation_qualified']:
                continue
            evidence = f'research/work-items/RE-012-node115-{packet}/records.json'
            self.assertEqual(row['evidence'], evidence)
            record = json.loads((ROOT / evidence).read_bytes())['records'][0]
            self.assertEqual(row['target_body_sha256'], record['target_body_sha256'])
            self.assertEqual(row['source']['body_sha256'], record['source_body_sha256'])
            self.assertEqual((row['bytes'], row['raw_equal_bytes'], len(row['non_relocation_difference_offsets'])),
                             (size, equal, residual))
            self.assertEqual(row['non_relocation_difference_offsets'],
                             record['comparison']['non_relocation_difference_offsets'])
        near_misses = {
            0x3beb700: ('risk', 'RE-007-node115-risk-available-margin', 626, 569, [45, 294]),
        }
        for address, (component, packet, size, equal, residual) in near_misses.items():
            row, = [r for r in fp_rows if r['start'] == address]
            self.assertEqual(row['component'], component)
            if row['relocation_qualified']:
                continue
            evidence = f'research/work-items/{packet}/records.json'
            self.assertEqual(row['evidence'], evidence)
            record = json.loads((ROOT / evidence).read_bytes())['records'][0]
            self.assertEqual(row['source']['body_sha256'], record['source_body_sha256'])
            self.assertEqual((row['bytes'], row['raw_equal_bytes'], row['non_relocation_difference_offsets']),
                             (size, equal, residual))
            self.assertEqual(row['non_relocation_difference_offsets'], record['non_relocation_difference_offsets'])
        # RE-007 includes standalone comparisons and one unmasked oracle record.
        # Preserve every residual, including its exact offset, in the global census.
        risk_candidates = {
            0x483cdf0: ('RE-007-risk-oracle-bin', 1064, 376, 688,
                        '6a36fd962b6b139be511b1b64c1dc182235efb3a46f4dbdeeb6d0797e70c7401'),
            0x3bf61d0: ('RE-007-risk-spot-price-route', 836, 754, 13,
                        '07c4821e6dbe33f6eb04216aef54c8b5a8aaa60e511ad8c509a74f5236bd0913'),
            0x38b60e0: ('RE-007-risk-margin-vec-writer', 1263, 1089, 93,
                        '44ac70531f5a9130e2e11318a2f8f68260a4f51d29b97dcaa9d4cc244c138ef5'),
        }
        for address, (packet, size, equal, count, pin) in risk_candidates.items():
            row, = [r for r in fp_rows if r['start'] == address]
            self.assertEqual(row['component'], 'risk')
            if row['relocation_qualified']:
                continue
            self.assertEqual(row['evidence'], f'research/work-items/{packet}/records.json')
            record = json.loads((ROOT / row['evidence']).read_bytes())
            if address == 0x483cdf0:
                record, = [r for r in record['records'] if r['start'] == address]
                self.assertEqual(row['relocation_bytes'], 0)
                self.assertEqual(record['raw_difference_offsets'], row['non_relocation_difference_offsets'])
                comparison = record
            else:
                comparison = record['comparison']
            self.assertEqual(row['source']['body_sha256'], record['source_body_sha256'])
            self.assertEqual(row['target_body_sha256'], record['target_body_sha256'])
            residual = row['non_relocation_difference_offsets']
            self.assertEqual((row['bytes'], row['raw_equal_bytes'], len(residual)), (size, equal, count))
            self.assertEqual(residual, comparison['non_relocation_difference_offsets'])
            self.assertEqual(byte_progress.digest(json.dumps(residual).encode()), pin)
        # Partial comparisons that their own packets registered later, each with the
        # residual its evidence records: #11389 BookFlags JSON copy (one differing byte),
        # #3916 oracle special-duration (unmatched, no relocation masks), #3916
        # built-in tier initializer (three instruction-order differences) and #3929
        # Locus.ust UserState JSON reader (eight stack displacement differences).
        later_partials = {
            0x3699620: ('exchange', 'RE-010-p15-bookflags-abci-copy/comparison.json', 1134,
                        lambda d: next(r for r in d['records'] if r['start'] == 0x3699620)['differing_offsets']),
            0x366f900: ('risk', 'RE-007-risk-oracle-special-duration/records.json', 740,
                        lambda d: d['raw_mismatch_offsets']),
            0x38dfb50: ('risk', 'RE-007-risk-builtin-tier-aligned/records.json', 1450,
                        lambda d: d['comparison']['non_relocation_difference_offsets']),
            0x40630d0: ('exchange', 'RE-001-node115-l1-ust-row/windows.json', 4250,
                        lambda d: next(r for r in d['records'] if r['start'] == 0x40630d0)
                        ['comparison']['non_relocation_difference_offsets']),
        }
        for address, (component, evidence, size, residual) in later_partials.items():
            row, = [r for r in fp_rows if r['start'] == address]
            self.assertEqual((row['component'], row['bytes']), (component, size))
            if row['relocation_qualified']:
                continue
            self.assertEqual(row['evidence'], f'research/work-items/{evidence}')
            record = json.loads((ROOT / row['evidence']).read_bytes())
            self.assertEqual(row['non_relocation_difference_offsets'], residual(record))
        # The action and pair-set packets retain equal-length negative
        # comparisons. Check their full residuals independently of the risk
        # candidates above. An unlisted failure still fails the census.
        other_partials = {
            # The three orderbook links share five fixed-byte differences.
            **{a: ('assets', 1132, raw, 52, 5,
                   'c79f61ba9052c32d5c2c22ba3fb6cc3bff73d7fff0e183574bcac83d2d24a6c1')
               for a, raw in ((0x2c51ab0, 1080), (0x55c1110, 1082), (0x55c1580, 1082))},
            **{a: ('exchange', 655, 605, 48, 11,
                   '62241c2b5004f0f28f05bdd2aca2ea8208eabdb58bb99328233d8f20e7ab87db')
               for a in (0x55a22c0, 0x55a2550)},
            0x38cca40: ('dex-registry', 477, 408, 43, 29,
                        '3019579e4d38d7847d84632cb5f7f93616895d0e7491f0d8dd36b755304db00f'),
            # Four 775-byte sweep specializations have the same 51 residuals.
            **{a: ('orderbook', 775, 676, 56, 51,
                   '47a7f7864cbacf412f6ef14a3fcb02c145818514c82d30ab6a51512f8293866e')
               for a in (0x58f9f90, 0x58fa2a0, 0x58fa5b0, 0x58fa8c0)},
            0x5aed4a0: ('orderbook', 554, 546, 8, 2,
                        '79e29ad18361a7ea51a94d57f7d7049b0733abbe8738337006570f9e5ba2c24d'),
            0x4487fa0: ('risk', 525, 468, 52, 7,
                        'bfb9fa8a4f1bade2811894bed2e29dde3a30bd7dd3b16446af879a75d95375e7'),
            # The asset price lookup differs at the equivalent unsigned
            # comparisons > 9999 and >= 10000 (offsets 103 and 107).
            0x366c160: ('assets', 571, 508, 64, 2,
                        '93e3254b7aa42d9dc1c6bd2b68e52fe402dc996abd38dcdf58c517d648ac34ee'),
            # The foundation wait-spec probe has a different order for
            # four stores. Keep all fourteen byte differences visible.
            0x154a8a0: ('foundation', 343, 283, 48, 14,
                        '94c03b7f99285c6363c987bc6beab81395205da5dfd12b5b3081048366bba7d2'),
            0x46d4190: ('action-wire', 2667, 1534, 0, 1133,
                        '1a99a7fdf50b278b67a8cbf4139a662d142c2ecf09044bc7f7a0df7a9158eb54'),
            0x2bf2a60: ('dex-registry', 525, 434, 32, 59,
                        'eb98ca0b70cba0b2d2c9a0e6ea459701bc8b2cc76d0d609b8ae45c1387d19a1d'),
            0x54cf1b0: ('dex-registry', 525, 436, 32, 59,
                        'eb98ca0b70cba0b2d2c9a0e6ea459701bc8b2cc76d0d609b8ae45c1387d19a1d'),
            0x2c76380: ('action-dispatch', 860, 784, 40, 38,
                        'd634189081e2eadbab522a16b09ae04214cac43c5e8780143a067ea72fbe3b2c'),
        }
        for address, (component, size, raw, fields, count, digest) in other_partials.items():
            row, = [r for r in fp_rows if r['start'] == address]
            self.assertEqual((row['component'], row['bytes']), (component, size))
            if row['relocation_qualified']:
                continue
            residual = row['non_relocation_difference_offsets']
            self.assertEqual((row['raw_equal_bytes'], row['relocation_bytes'], len(residual)),
                             (raw, fields, count))
            self.assertEqual(byte_progress.digest(json.dumps(residual).encode()), digest)
        # Every census, rebuilt and map-census window pinned above must stay relocation-qualified.
        census_ev = 'research/work-items/RE-001-node115-first-party-byte-census/'
        for r in fp_rows:
            if r['id'] in rebuilt_ids or r['id'] in map_ids or r['evidence'].startswith(census_ev):
                self.assertTrue(r['relocation_qualified'], r['id'])
            elif not r['relocation_qualified']:
                # Later packets may register documented same-extent partial comparisons;
                # require honest residuals, complete extent and committed evidence.
                self.assertFalse(r['raw_equal'], r['id'])
                self.assertTrue(r['non_relocation_difference_offsets'], r['id'])
                self.assertEqual(r['bytes'], r['end'] - r['start'], r['id'])
                if 'length' in r['source']:
                    self.assertEqual(r['source']['length'], r['bytes'], r['id'])
                self.assertTrue((ROOT / r['evidence']).is_file(), r['id'])
        self.assertEqual((greeting['component'], greeting['end']), ('transport', 0x2ce172e))
        self.assertEqual(greeting['target_body_sha256'],
                         'a155458d93d8ec171c7d59ac155a452c50d29827c423acaf0233fd5c26c75bfb')
        if not greeting['relocation_qualified']:
            self.assertEqual(greeting['id'], 'node115-fp-async-greeting-2ce1590')
            self.assertEqual(greeting['source']['body_sha256'],
                             '154241cb2d61a04a1f2cd720d4c1dd90355508f7471361228933354507f0b24c')
            self.assertEqual((greeting['bytes'], greeting['raw_equal_bytes'],
                              greeting['relocation_bytes'], greeting['equal_non_relocation_bytes']),
                             (414, 356, 24, 356))
            self.assertEqual(greeting['non_relocation_difference_offsets'], [
                102, 106, 111, 115, 119, 164, 170, 174, 189, 347, 363, 368, 369,
                370, 371, 372, 373, 374, 375, 376, 377, 378, 379, 381, 382, 383,
                384, 385, 387, 388, 389, 390, 391, 393,
            ])
        # Distinguish the constructor packet from lazy admission, scope and count.
        # A relocation packet has filled the fields of these rows since: compare the row it replaced.
        packet = 'research/work-items/RE-001-node115-l1map-lazy-constructors/comparison.json'
        lazy = []
        for ident in sorted(first_party):
            w = live[ident]
            if w['evidence'] == packet or (w.get('prior_candidate') or {}).get('evidence') == packet:
                old = chain.pinned(w, lambda old: old['evidence'] == packet)
                lazy.append(dict(chain.compare(old), start=old['start'], bytes=old['end'] - old['start']))
        self.assertEqual({r['start']: (r['bytes'], r['raw_equal_bytes'], r['relocation_bytes'])
                          for r in lazy}, {0x24226c0: (279, 259, 24), 0x4da4790: (279, 259, 24),
                                          0x2422930: (263, 242, 24), 0x4da5330: (263, 241, 24)})
        timers = [r for r in fp_rows if r['evidence'] ==
                  'research/work-items/RE-002-node115-elf-timer-link/records.json']
        self.assertEqual(sorted((r['start'], r['bytes']) for r in timers),
                         [(0x15d5cb0, 955), (0x15ebbe0, 955), (0x2d4f8b0, 784)])
        self.assertTrue(all(r['raw_equal'] and not r['relocation_bytes'] for r in timers))
        visitor_packet = 'research/work-items/RE-001-node115-visitor-diagnostics'
        visitors = [r for r in fp_rows if r['evidence'] == visitor_packet + '/comparison.json']
        self.assertEqual(len(visitors), 80)
        self.assertTrue(all(r['raw_equal'] and not r['relocation_bytes'] for r in visitors))
        for row in visitors:
            self.assertEqual(row['id'], row['prior_candidate']['id'])
            self.assertEqual(row['target_body_sha256'], row['prior_candidate']['target_body_sha256'])
            self.assertIsNotNone(row['prior_candidate']['relocations'])
        # The key-taking 244-byte lookup also occurs as std::thread::LocalKey::with.
        self.assertIn('node115-fp-held-identity-154cd10', {r['id'] for r in fp_rows})
        self.assertEqual(next(r for r in dep_rows if r['id'] == 'node115-held-identity-15d3ff0')['dependency'],
                         'rust-std')
        self.assertGreaterEqual(len(dep_rows), 73567)
        self.assertEqual([(r['start'], r['bytes'], r['dependency'], r['raw_equal'])
                          for r in sorted(dep_rows, key=lambda x: x['start'])
                          if r['id'].startswith('node115-elf-panic-tls-')],
                         [(0x5c9f140, 14, 'rust-std', True), (0x5c9f150, 50, 'rust-std', True)])
        self.assertEqual(sum(c['windows'] for c in coverage['components'].values()), len(fp_rows))
        self.assertEqual(
            sum(c['bytes'] for c in coverage['components'].values()),
            sum(r['bytes'] for r in fp_rows),
        )

    def test_btree_tracking_layouts_and_caller_collisions(self):
        from freeze_snapshot_115 import read_va

        packet = ROOT / 'research/work-items/RE-002-node115-btree-tracking-layouts'
        report = json.loads((packet / 'linked-comparison.json').read_bytes())
        image = (ROOT / 'artifacts/node/115/hl-node').read_bytes()
        self.assertEqual(byte_progress.digest(image), report['target_sha256'])
        for name, digest in report['inputs'].items():
            self.assertEqual(byte_progress.digest((ROOT / name).read_bytes()), digest)
        raw, linked = [(packet / (name + '.bin')).read_bytes() for name in ('unlinked', 'linked-code')]
        self.assertEqual(byte_progress.digest(linked), report['linked_sha256'])
        records = {r['start']: r for r in report['records']}
        parent = packet.parent / 'RE-002-node115-btree-ancestor-repair/comparison.json'
        leaves = {a for a, r in records.items() if r['method'] == '14remove_leaf_kv'}
        missed = set(report['unmatched_leaves'])
        self.assertEqual((len(records), len(leaves), len(missed)), (50, 7, 36))
        self.assertEqual(leaves | missed, set(json.loads(parent.read_bytes())['unmatched_leaves']))

        decisions = {r['start']: r for r in report['decisions']}
        rejected = set()
        trials = predicted = 0
        for a, d in decisions.items():
            self.assertIn(a, d['siblings'])
            self.assertEqual(len(d['fields']), 2)
            self.assertTrue(all(a - 2**18 <= v < a for v in d['same_length']))
            candidates = d['same_layout'] or d['same_length']
            self.assertEqual(candidates, d['candidates'])
            self.assertTrue(set(candidates) <= set(d['same_length']))
            self.assertEqual({t['destination'] for t in d['trials']},
                             set(candidates) | set(d['compiler_edges']))
            wins = [t['destination'] for t in d['trials'] if not t['differences']]
            self.assertEqual(len(wins), 1)
            for f in d['fields']:
                site = a + f['offset']
                self.assertEqual(site + 4 + struct.unpack('<i', read_va(image, site, 4))[0], wins[0])
            if len(d['compiler_edges']) == 1 and d['compiler_edges'] != wins:
                self.assertGreater(len(d['siblings']), 1)
                rejected.add(a)
            if d['prediction'] is not None:
                self.assertEqual(d['prediction'], wins[0])
                if len(candidates) > 1:
                    self.assertEqual(d['siblings'], [a])
                    self.assertEqual(d['compiler_edges'], wins)
                predicted += 1
            else:
                self.assertGreater(len(candidates), 1)
                if a in records:
                    self.assertEqual(records[a]['relocations'], d['fields'])
            trials += len(d['trials'])
        self.assertEqual(sorted(rejected), report['rejected_singletons'])
        self.assertEqual((len(decisions), predicted, len(rejected), trials), (111, 44, 11, 275))

        extent = exact = masked = fixed = tables = 0
        for a, rec in records.items():
            size, pending = rec['length'], rec['relocations']
            self.assertEqual((rec['offset'], rec['end']), (extent, a + size))
            source = bytearray(raw[extent:extent+size])
            target = read_va(image, a, size)
            self.assertEqual(byte_progress.digest(source), rec['source_sha256'])
            self.assertEqual(byte_progress.digest(target), rec['target_sha256'])
            self.assertEqual(len(rec['fields']), rec['wrong_binding_mismatches'])
            for f in rec['fields'] + pending:
                off = f['offset']
                self.assertEqual((f['width'], f['addend'], source[off:off+4]), (4, -4, bytes(4)))
                if f in pending:
                    self.assertEqual(f['kind'], 4)
                    continue
                dest = f['destination']
                if f['kind'] == 4 and f['symbol'] != '_Unwind_Resume':
                    if a in decisions:
                        self.assertEqual(decisions[a]['prediction'], dest)
                    else:
                        self.assertIn(dest, report['helpers'])
                struct.pack_into('<i', source, off, dest - a - off - 4)
                fixed += 1
            self.assertEqual(source, linked[extent:extent+size])
            self.assertEqual(byte_progress.digest(source), rec['sha256'])
            self.assertEqual(byte_progress.compare(bytes(source), target, pending), rec['placed'])
            self.assertTrue(rec['placed']['relocation_qualified'])
            self.assertEqual(source == target, not pending)
            extent += size
            masked += len(pending)
            tables += 'lsda_bytes' in rec['unwind']
            exact += size if not pending else 0
        self.assertEqual((len(raw), len(linked), extent, exact), (48947, 48947, 48947, 44231))
        self.assertEqual((fixed, masked, tables), (436, 5, 2))

    def test_btree_ancestor_repair_and_cleanup_calls(self):
        from freeze_snapshot_115 import read_va

        packet = ROOT / 'research/work-items/RE-002-node115-btree-ancestor-repair'
        report = json.loads((packet / 'comparison.json').read_bytes())
        image = (ROOT / 'artifacts/node/115/hl-node').read_bytes()
        self.assertEqual(byte_progress.digest(image), report['target_sha256'])
        for name, digest in report['inputs'].items():
            self.assertEqual(byte_progress.digest((ROOT / name).read_bytes()), digest)
        raw, linked = [(packet / (name + '.bin')).read_bytes() for name in ('unlinked', 'placed')]
        self.assertEqual(byte_progress.digest(linked), report['placed_sha256'])
        records = {r['start']: r for r in report['records']}
        prior = {r['start'] for r in report['witnesses']}
        self.assertFalse(records.keys() & prior)
        self.assertEqual((len(records), len(prior), len(report['bindings'])), (52, 129, 75))
        parent = packet.parent / 'RE-002-node115-btree-strides/linked-comparison.json'
        leaves = {a for a, r in records.items() if r['method'] == '14remove_leaf_kv'}
        missed = set(report['unmatched_leaves'])
        self.assertEqual((len(leaves), len(missed)), (40, 43))
        self.assertEqual(leaves | missed, set(json.loads(parent.read_bytes())['unmatched_leaves']))
        choices = {}
        for r in report['cleanup_callers']:
            start = r['start']
            self.assertNotIn(start, records.keys() | prior)
            caller = read_va(image, start, r['end'] - start)
            self.assertEqual(byte_progress.digest(caller), r['target_sha256'])
            self.assertEqual(len(set(r['loads'])), 8)
            for site in r['sites']:
                self.assertEqual(caller[site-start], 0xe8)
                self.assertEqual(site + 5 + struct.unpack_from('<i', caller, site-start+1)[0],
                                 r['destination'])
            self.assertEqual(r['selected'], len(set(r['sites'])) == 7)
            if r['selected']:
                choices.setdefault((r['group'], r['displacement']), set()).add(r['destination'])

        extent = fixed = masks = tables = exact = trials = drops = 0
        for start, rec in records.items():
            size, pending = rec['end'] - start, rec['relocations']
            self.assertEqual(rec['source_offset'], extent)
            source = bytearray(raw[extent:extent+size])
            target = read_va(image, start, size)
            self.assertEqual(byte_progress.digest(source), rec['compiler_sha256'])
            self.assertEqual(byte_progress.digest(target), rec['target_sha256'])
            self.assertEqual(len(rec['fields']), rec['wrong_binding_mismatches'])
            options = {o['offset']: o for o in rec['options']}
            for f in rec['fields'] + pending:
                off = f['offset']
                self.assertEqual((f['width'], f['addend'], source[off:off+4]), (4, -4, bytes(4)))
                if '4drop17h' in f['symbol']:
                    key = (rec['cluster'], rec['length_field'])
                    self.assertEqual(options[off]['candidates'], sorted(choices.get(key, set())))
                    drops += f not in pending
                if f in pending:
                    self.assertEqual(f['kind'], 4)
                    self.assertNotEqual(len(options[off]['candidates']), 1)
                    continue
                dest = f['destination']
                if f['kind'] == 4 and f['symbol'] != '_Unwind_Resume':
                    self.assertEqual(options[off]['candidates'], [dest])
                    if '4drop17h' not in f['symbol']:
                        self.assertIn(dest, records.keys() | prior)
                struct.pack_into('<i', source, off, dest - start - off - 4)
                fixed += 1
            self.assertEqual(source, linked[extent:extent+size])
            self.assertEqual(byte_progress.digest(source), rec['source_body_sha256'])
            self.assertEqual(byte_progress.compare(bytes(source), target, pending), rec['placed'])
            self.assertTrue(rec['placed']['relocation_qualified'])
            self.assertEqual(source == target, not pending)
            for f in pending:
                off = f['offset']
                opt = options[off]
                if not opt['candidates']:
                    continue
                winners = 0
                for trial in opt['trials']:
                    sample = source.copy()
                    struct.pack_into('<i', sample, off, trial['destination'] - start - off - 4)
                    rest = [other for other in pending if other != f]
                    self.assertEqual(byte_progress.digest(sample), trial['sha256'])
                    self.assertEqual(byte_progress.compare(bytes(sample), target, rest), trial['comparison'])
                    winners += trial['comparison']['relocation_qualified']
                    trials += 1
                self.assertEqual(winners, 1)
            extent += size
            masks += len(pending)
            tables += 'lsda_bytes' in rec['unwind']
            exact += size if not pending else 0
        self.assertEqual((len(raw), len(linked), extent, exact), (73008, 73008, 73008, 44833))
        self.assertEqual((fixed, masks, tables, trials, drops), (947, 17, 24, 24, 9))

    def test_btree_strides_and_separate_drop_witness(self):
        from freeze_snapshot_115 import read_va

        packet = ROOT / 'research/work-items/RE-002-node115-btree-strides'
        report = json.loads((packet / 'linked-comparison.json').read_bytes())
        image = (ROOT / 'artifacts/node/115/hl-node').read_bytes()
        self.assertEqual(byte_progress.digest(image), report['target_sha256'])
        for name, digest in report['inputs'].items():
            self.assertEqual(byte_progress.digest((ROOT / name).read_bytes()), digest)
        raw, linked, finite = [(packet / (name + '.bin')).read_bytes()
                               for name in ('unlinked', 'linked-code', 'finite-code')]
        self.assertEqual(byte_progress.digest(linked), report['linked_sha256'])
        records = {r['start']: r for r in report['records']}
        prior = {w['start'] for w in report['witnesses']}
        self.assertFalse(records.keys() & prior)
        self.assertEqual((len(records), len(prior)), (84, 163))
        parent = packet.parent / 'RE-002-node115-btree-removal-layouts' / 'comparison.json'
        old = set(json.loads(parent.read_bytes())['unmatched_leaves'])
        self.assertEqual(sorted(old & (records.keys() | prior)), report['recovered_leaves'])
        self.assertEqual(sorted(old - records.keys() - prior), report['unmatched_leaves'])
        self.assertEqual(len(report['unmatched_leaves']), 83)
        for w in report['witnesses']:
            for offset, dest in w['shared']:
                site = w['start'] + offset
                self.assertEqual(read_va(image, site, 4), struct.pack('<i', dest - site - 4))

        witness = report['pair_drop']
        start = witness['start']
        self.assertNotIn(start, records.keys() | prior)
        self.assertEqual(byte_progress.digest(read_va(image, start, witness['end'] - start)),
                         witness['target_sha256'])
        self.assertEqual((len(witness['calls']), len(witness['candidates'])), (7, 3))
        self.assertEqual({dest for _, dest in witness['calls']}, {0x34ae4d0})
        for site, dest in witness['calls']:
            self.assertEqual(read_va(image, site, 5), b'\xe8' + struct.pack('<i', dest - site - 5))
        self.assertEqual({t['destination'] for t in witness['rejected']},
                         set(witness['candidates']) - {0x34ae4d0})
        self.assertTrue(all(t['differences'] for t in witness['rejected']))

        extent = fixed = masks = exact = trials = tables = 0
        for start, rec in records.items():
            size, pending = rec['length'], rec['relocations']
            self.assertEqual(rec['offset'], extent)
            source = bytearray(raw[extent:extent+size])
            target = read_va(image, start, size)
            self.assertEqual(byte_progress.digest(source), rec['source_sha256'])
            self.assertEqual(byte_progress.digest(target), rec['target_sha256'])
            self.assertEqual(len(rec['fields']), rec['wrong_binding_mismatches'])
            for f in rec['fields']:
                off, dest = f['offset'], f['destination']
                self.assertEqual(source[off:off+4], bytes(4))
                self.assertEqual((f['width'], f['addend']), (4, -4))
                if f['kind'] == 4 and f['symbol'] != '_Unwind_Resume':
                    self.assertIn(dest, records.keys() | prior)
                    if 'drop_in_place' in f['symbol']:
                        self.assertEqual((start, dest), (0x35a7830, 0x34ae4d0))
                struct.pack_into('<i', source, off, dest - start - off - 4)
                fixed += 1
            self.assertEqual(source, linked[extent:extent+size])
            self.assertEqual(byte_progress.digest(source), rec['sha256'])
            self.assertTrue(byte_progress.compare(bytes(source), target, pending)['relocation_qualified'])
            self.assertEqual(source == target, not pending)
            extent += size
            masks += len(pending)
            tables += 'lsda_bytes' in rec['unwind']
            if not pending:
                exact += size
                continue
            wins = 0
            for trial in rec['trials']:
                trial_code = source.copy()
                options = dict(zip((v['symbol'] for v in rec['options']), trial['destinations'], strict=True))
                for f in pending:
                    off = f['offset']
                    self.assertEqual((f['kind'], source[off:off+4]), (4, bytes(4)))
                    struct.pack_into('<i', trial_code, off, options[f['symbol']] - start - off - 4)
                self.assertEqual(byte_progress.digest(trial_code), trial['sha256'])
                self.assertEqual([i for i in range(size) if trial_code[i] != target[i]], trial['differences'])
                wins += trial_code == target
                trials += 1
            self.assertEqual(wins, 1)
            pos = rec['finite_offset']
            self.assertEqual(finite[pos:pos+size], target)
        self.assertEqual((len(raw), len(linked), extent, exact), (92873, 92873, 92873, 81326))
        self.assertEqual((fixed, masks, tables, trials, len(finite)), (1109, 24, 3, 36, 11547))

    def test_btree_removal_layouts_and_disjoint_references(self):
        from freeze_snapshot_115 import read_va

        packet = ROOT / 'research/work-items/RE-002-node115-btree-removal-layouts'
        report = json.loads((packet / 'comparison.json').read_bytes())
        image = (ROOT / 'artifacts/node/115/hl-node').read_bytes()
        self.assertEqual(byte_progress.digest(image), report['target_sha256'])
        for name, digest in report['inputs'].items():
            self.assertEqual(byte_progress.digest(layout_input(name).read_bytes()), digest)
        raw, placed, finite = [(packet / (name + '.bin')).read_bytes()
                               for name in ('unlinked', 'placed', 'finite-code')]
        subjects = {r['start'] for r in report['records']}
        witnesses = {w['start'] for w in report['witnesses']}
        self.assertEqual((len(subjects), len(witnesses), len(report['unmatched_leaves'])), (74, 90, 106))
        self.assertFalse(subjects & (witnesses | set(report['unmatched_leaves'])))
        for w in report['witnesses']:
            for offset, dest in w['shared']:
                pos = w['start'] + offset
                self.assertEqual(read_va(image, pos, 4), struct.pack('<i', dest - pos - 4))

        extent = fixed = masks = exact = trials = tables = 0
        for rec in report['records']:
            start, size = rec['start'], rec['end'] - rec['start']
            self.assertEqual(rec['source_offset'], extent)
            code = bytearray(raw[extent:extent+size])
            target = read_va(image, start, size)
            self.assertEqual(byte_progress.digest(target), rec['target_sha256'])
            self.assertEqual(byte_progress.digest(code), rec['compiler_sha256'])
            for f in rec['fields']:
                off = f['offset']
                self.assertEqual(code[off:off+4], bytes(4))
                self.assertEqual((f['width'], f['addend']), (4, -4))
                if f['kind'] == 4 and 'BalancingContext' in f['symbol']:
                    self.assertIn(f['destination'], subjects | witnesses)
                struct.pack_into('<i', code, off, f['destination'] - start - off - 4)
                fixed += 1
            self.assertEqual(code, placed[extent:extent+size])
            extent += size
            remaining = rec['relocations']
            self.assertTrue(byte_progress.compare(bytes(code), target, remaining)['relocation_qualified'])
            self.assertEqual(code == target, not remaining)
            for f in remaining:
                self.assertEqual(f['kind'], 4)
                self.assertEqual(code[f['offset']:f['offset']+4], bytes(4))
            masks += len(remaining)
            exact += size if not remaining else 0
            tables += 'lsda_bytes' in rec['unwind']
            for trial in rec.get('trials', []):
                options = {q['symbol']: addr for q, addr in zip(rec['options'], trial['destinations'], strict=True)}
                candidate = code.copy()
                for f in remaining:
                    off = f['offset']
                    struct.pack_into('<i', candidate, off, options[f['symbol']] - start - off - 4)
                self.assertEqual(byte_progress.digest(candidate), trial['sha256'])
                self.assertEqual([i for i in range(size) if candidate[i] != target[i]], trial['differences'])
                trials += 1
            if 'trials' in rec:
                self.assertTrue(remaining)
                self.assertEqual(sum(not t['differences'] for t in rec['trials']), 1)
                pos = rec['finite_offset']
                self.assertEqual(finite[pos:pos+size], target)
        self.assertEqual((len(raw), len(placed), extent, exact), (116679, 116679, 116679, 63227))
        self.assertEqual((fixed, masks, tables, trials, len(finite)), (1363, 29, 15, 20, 8064))

    def test_rejected_map_drops_with_alternate_iterator_layouts(self):
        from freeze_snapshot_115 import read_va

        path = 'research/work-items/RE-002-node115-l1map-drop-layouts'
        packet = ROOT / path
        report = json.loads((packet / 'comparison.json').read_bytes())
        image = (ROOT / 'artifacts/node/115/hl-node').read_bytes()
        self.assertEqual(byte_progress.digest(image), report['target_sha256'])
        for name, digest in report['inputs'].items():
            self.assertEqual(byte_progress.digest(layout_input(name).read_bytes()), digest, name)
        parent = packet.parent / 'RE-002-node115-l1map-nested-drops'
        rejected = json.loads((parent / 'comparison.json').read_bytes())['rejected']
        self.assertEqual(sorted(r['start'] for r in rejected), [r['start'] for r in report['records']])
        original = (packet / 'unlinked.bin').read_bytes()
        placed = (packet / 'placed.bin').read_bytes()
        self.assertEqual((len(original), len(placed)), (53000, 53000))
        registry = byte_progress.load_registry(ROOT, 'research/byte-windows.json')
        rows = {r['start']: r for r in registry['windows']}
        changed = {a for a, row in rows.items() if row['evidence'] == path + '/comparison.json'}
        prior = {a for a in changed if 'prior_candidate' in rows[a]}
        self.assertEqual((len(changed - prior), len(prior)), (77, 60))
        self.assertEqual(sum(rows[a]['end']-a for a in changed - prior), 12479)
        self.assertEqual(sum(rows[a]['end']-a for a in prior), 14893)
        self.assertEqual(sum(rows[a]['dependency'] == 'rust-alloc' for a in prior), 7)
        iters = {r['start']: r for r in report['iterators']}
        drops = {r['start'] for r in report['records']}
        candidates = {r['start'] for r in report['unplaced']}
        outside = {int(a): rec for a, rec in report['witnesses'].items()}
        self.assertEqual((len(iters), len(drops), len(candidates), len(outside)), (28, 168, 6, 198))
        self.assertFalse((iters.keys() | drops | candidates) & outside.keys())
        self.assertTrue(changed <= iters.keys() | drops)
        self.assertFalse(candidates & changed)
        for a, witness in outside.items():
            for off, address in zip(witness['offsets'], witness['locations'], strict=True):
                self.assertEqual(read_va(image, a+off-3, 3), b'\x48\x8d\x3d')
                delta, = struct.unpack('<i', read_va(image, a+off, 4))
                self.assertEqual(address, a+off+4+delta)
        controls = extent = trials = 0
        for rec in report['iterators'] + report['records']:
            a, pos = rec['start'], rec['source_offset']
            self.assertEqual(pos, extent)
            n = rec['end'] - a
            extent += n
            code = bytearray(original[pos:extent])
            actual = read_va(image, a, n)
            self.assertEqual(byte_progress.digest(code), rec['compiler_sha256'])
            self.assertEqual(byte_progress.digest(actual), rec['target_sha256'])
            self.assertEqual(rows[a]['source']['body_sha256'], rec['target_sha256'])
            self.assertIsNone(rows[a]['relocations'])
            if a in prior:
                old = rows[a]['prior_candidate']
                self.assertIsNotNone(old['relocations'])
                self.assertEqual(old['source']['body_sha256'], rec['compiler_sha256'])
            for f in rec['fields']:
                offset = f['offset']
                self.assertEqual((f['width'], f['addend'], code[offset:offset+4]), (4, -4, bytes(4)))
                struct.pack_into('<i', code, offset, f['destination'] - a - offset - 4)
                self.assertNotEqual(struct.unpack_from('<i', actual, offset)[0],
                                    f['destination'] - a - offset - 3)
                controls += 1
            self.assertEqual(code, actual)
            self.assertEqual(code, placed[pos:extent])
            if a in iters:
                refs = [f['destination'] for f in rec['fields'] if f['kind'] == 2]
                self.assertEqual(len(refs), 2)
                self.assertGreaterEqual(len(set(rec['witnesses'])), 2)
                for v in rec['witnesses']:
                    self.assertLess(abs(a - v), 65536)
                    self.assertEqual(refs, outside[v]['locations'])
                data = bytes.fromhex(rec['unwind']['lsda_bytes'])
                self.assertEqual(data, read_va(image, int(rec['unwind']['lsda'], 16), len(data)))
                continue
            call, = (f for f in rec['fields'] if f['kind'] == 4)
            self.assertEqual(iters[call['destination']]['symbol'], call['symbol'])
            self.assertEqual(iters[call['destination']]['units'], rec['units'])
            matches = []
            for choice in rec['alternatives']:
                trials += 1
                dest = choice['iterator']
                self.assertEqual(iters[dest]['units'], choice['units'])
                trial = code.copy()
                struct.pack_into('<i', trial, call['offset'], dest - a - call['offset'] - 4)
                self.assertEqual(byte_progress.digest(trial), choice['sha256'])
                self.assertEqual([i for i in range(n) if trial[i] != actual[i]], choice['differences'])
                if actual == trial:
                    matches.append(choice['symbol'])
            self.assertEqual(matches, [rec['symbol']])
        self.assertEqual((extent, controls, trials), (53000, 560, 1208))

    def test_nested_map_drops_and_rejected_iterator_predictions(self):
        from freeze_snapshot_115 import read_va

        path = 'research/work-items/RE-002-node115-l1map-nested-drops'
        packet = ROOT / path
        report = json.loads((packet / 'comparison.json').read_bytes())
        image = (ROOT / 'artifacts/node/115/hl-node').read_bytes()
        self.assertEqual(byte_progress.digest(image), report['target_sha256'])
        for name, digest in report['inputs'].items():
            self.assertEqual(byte_progress.digest(layout_input(name).read_bytes()), digest, name)
        original = (packet / 'unlinked.bin').read_bytes()
        placed = (packet / 'placed.bin').read_bytes()
        self.assertEqual((len(original), len(placed)), (106252, 106252))
        registry = byte_progress.load_registry(ROOT, 'research/byte-windows.json')
        rows = {r['start']: r for r in registry['windows']}
        changed = {a for a, row in rows.items() if row['evidence'] == path + '/comparison.json'}
        self.assertEqual(len(changed), 275)
        prior = {a for a in changed if 'prior_candidate' in rows[a]}
        self.assertEqual(len(prior), 45)
        self.assertEqual(sum(rows[a]['end']-a for a in prior), 7343)
        self.assertEqual(sum(rows[a]['end']-a for a in changed - prior), 39715)
        calls = {p[k] for p in report['paths'] for k in ('local', 'pair', 'outer')}
        self.assertEqual((len(report['paths']), len(calls)), (14, 40))
        self.assertEqual(len(report['candidates']), 22)
        self.assertEqual([len(report[k]) for k in ('records', 'rejected', 'iterators')], [379, 168, 17])
        accepted = {r['start'] for r in report['records']}
        self.assertTrue(calls | changed <= accepted)
        controls = lsda_count = 0
        extent = 0
        seen = set()
        for kind in ('records', 'iterators', 'rejected'):
            for rec in report[kind]:
                a = rec['start']
                self.assertNotIn(a, seen)
                seen.add(a)
                self.assertIn(a, report['candidates'][rec['symbol']])
                size, off = rec['end'] - a, rec['source_offset']
                extent += size
                raw = bytearray(original[off:off+size])
                actual = read_va(image, a, size)
                self.assertEqual(byte_progress.digest(raw), rec['compiler_sha256'])
                self.assertEqual(byte_progress.digest(actual), rec['target_sha256'])
                for f in rec['fields']:
                    pos = f['offset']
                    self.assertEqual((f['width'], f['addend'], raw[pos:pos+4]), (4, -4, bytes(4)))
                    struct.pack_into('<i', raw, pos, f['destination'] - 4 - a - pos)
                    if kind == 'records':
                        self.assertNotEqual(struct.unpack_from('<i', actual, pos)[0],
                                            f['destination'] - 3 - a - pos)
                        controls += 1
                self.assertEqual(raw, placed[off:off+size])
                self.assertEqual(byte_progress.digest(raw), rec['source_body_sha256'])
                if kind == 'rejected':
                    self.assertNotIn(a, changed)
                    self.assertNotEqual(raw, actual)
                    self.assertEqual([i for i in range(size) if raw[i] != actual[i]], rec['differences'])
                    continue
                self.assertEqual(raw, actual)
                self.assertIsNone(rows[a]['relocations'])
                self.assertEqual(rows[a]['source']['body_sha256'], rec['target_sha256'])
                if kind == 'iterators':
                    self.assertNotIn(a, changed)
                    continue
                self.assertEqual(rows[a]['dependency'], 'rust-core')
                if a in prior:
                    old = rows[a]['prior_candidate']
                    self.assertTrue(rows[a]['id'].startswith('node115-w20-unattributed-b-'))
                    self.assertIsNotNone(old['relocations'])
                    self.assertEqual(old['source']['body_sha256'], rec['compiler_sha256'])
                unwind = rec['unwind']
                if unwind['lsda']:
                    table = bytes.fromhex(unwind['lsda_bytes'])
                    self.assertEqual(read_va(image, int(unwind['lsda'], 16), len(table)), table)
                    lsda_count += 1
        self.assertEqual(extent, len(original))
        self.assertEqual((controls, lsda_count), (920, 45))
        self.assertEqual(controls, report['operand_controls'])
        self.assertEqual(len(report['nearest_failures']), 4)
        for failure in report['nearest_failures']:
            trial = bytes.fromhex(failure['trial'])
            self.assertIn(failure['start'], accepted)
            self.assertNotEqual(trial, read_va(image, failure['start'], len(trial)))

    def test_map_recursive_insert_placements_and_search_exclusions(self):
        from freeze_snapshot_115 import read_va

        path = 'research/work-items/RE-002-node115-l1map-recursion'
        packet = ROOT / path
        report = json.loads((packet / 'comparison.json').read_bytes())
        image = (ROOT / 'artifacts/node/115/hl-node').read_bytes()
        self.assertEqual(report['target_sha256'], byte_progress.digest(image))
        original = (packet / 'unlinked.bin').read_bytes()
        placed = (packet / 'placed.bin').read_bytes()
        finite = (packet / 'finite-code.bin').read_bytes()
        self.assertEqual((len(original), len(placed), len(finite)), (66332, 66332, 37656))
        registry = byte_progress.load_registry(ROOT, 'research/byte-windows.json')
        # Recheck every original placement, including the nine preserved
        # candidates whose final cleanup has since been independently linked.
        rows = {}
        current = {r['start']: r for r in registry['windows'] if r['target'] == 'node115'}
        for entry in current.values():
            row = entry if entry['evidence'] == path + '/comparison.json' else entry.get('prior_candidate', {})
            if row.get('evidence') == path + '/comparison.json':
                rows[entry['start']] = row
        self.assertEqual(len(rows), 16)
        linked_path = 'research/work-items/RE-002-node115-l1map-insert-recursing-link'
        linked = ROOT / linked_path
        updates = json.loads((linked / 'linked-comparison.json').read_bytes())
        self.assertEqual(updates['target_sha256'], report['target_sha256'])
        source = (linked / 'source-code.bin').read_bytes()
        archive = (linked / 'linked-code.bin').read_bytes()
        self.assertEqual((len(source), len(archive)), (4184, 58576))
        predictions = {r['start']: r for r in updates['records']}
        self.assertEqual(len(predictions), 14)
        self.assertTrue(predictions.keys() <= rows.keys())
        self.assertEqual({v for v in predictions if rows[v]['relocations']},
                         {v for v in rows if rows[v]['relocations']})
        for va, prediction in predictions.items():
            self.assertEqual(prediction['id'], current[va]['id'])
            self.assertEqual(byte_progress.digest(source), prediction['source_sha256'])
            out = bytearray(source)
            for offset, kind, addend, index in prediction['fields']:
                self.assertIn(kind, (2, 4, 9))
                self.assertEqual(out[offset:offset+4], bytes(4))
                value = prediction['bindings'][index] + addend - va - offset
                struct.pack_into('<i', out, offset, value)
            off = prediction['offset']
            self.assertEqual(out, read_va(image, va, len(source)))
            self.assertEqual(out, archive[off:off+len(source)])
            self.assertEqual(current[va]['source']['body_sha256'], byte_progress.digest(out))
            self.assertIsNone(current[va]['relocations'])
            if rows[va]['relocations']:
                self.assertEqual(current[va]['source']['path'], linked_path + '/linked-code.bin')
                self.assertEqual(current[va]['source']['offset'], off)
                self.assertEqual(len(prediction['rejected_tuple_controls']), 1)
                self.assertGreater(prediction['rejected_tuple_controls'][0]['mismatches'], 0)
            else:
                self.assertEqual(current[va], rows[va])
        callers = {q['target']: q['sites'] for q in report['callers']}
        self.assertEqual((len(callers), sum(map(len, callers.values()))), (60, 67))
        witnesses = {q['start'] for q in report['witnesses']}
        self.assertEqual(len(witnesses), 38)
        self.assertFalse(witnesses.intersection(rows))
        self.assertEqual((len(report['rejected']), len(report['data'])), (7, 36))
        self.assertEqual(set(callers) - witnesses - set(rows),
                         {r['start'] for r in report['rejected']} - witnesses)
        for start, sites in callers.items():
            for site in sites:
                call = read_va(image, site['call'], 5)
                self.assertEqual(call[0], 0xe8)
                self.assertEqual(site['call'] + 5 + struct.unpack_from('<i', call, 1)[0], start)
        raw_count = controls = 0
        for i, rec in enumerate(report['records']):
            start, offset = rec['start'], rec['source_offset']
            size = rec['end'] - start
            row = rows[start]
            self.assertEqual((row['dependency'], row['source']['path']), ('rust-alloc', path + '/placed.bin'))
            self.assertIn(rec['parent'], {s['start'] for s in callers[start]})
            raw = bytearray(original[offset:offset+size])
            self.assertEqual(byte_progress.digest(raw), rec['compiler_sha256'])
            native = read_va(image, start, size)
            table = bytes.fromhex(rec['unwind']['lsda_bytes'])
            self.assertEqual(read_va(image, int(rec['unwind']['lsda'], 16), len(table)), table)
            for f in rec['fields']:
                pos = f['offset']
                self.assertEqual(raw[pos:pos+4], bytes(4))
                struct.pack_into('<i', raw, pos, f['destination'] - 4 - start - pos)
                self.assertEqual(raw[pos:pos+4], native[pos:pos+4])
                controls += 1
            self.assertEqual(placed[offset:offset+size], raw)
            self.assertEqual(byte_progress.compare(raw, native, rec['relocations']), rec['placed'])
            self.assertTrue(rec['placed']['relocation_qualified'])
            if not rec['relocations']:
                raw_count += 1
                self.assertEqual(raw, native)
                self.assertIsNone(row['relocations'])
                self.assertLessEqual(len(rec['choices']), 1)
                continue
            # Exactly one unbound PLT32. Neither trial enters this earlier candidate.
            self.assertEqual(row['relocations']['pointer'], ['records', i, 'relocations'])
            f, = rec['relocations']
            pos = f['offset']
            self.assertEqual((f['kind'], raw[pos:pos+4]), (4, bytes(4)))
            self.assertEqual(len(set(rec['choices'])), 2)
            self.assertNotEqual(raw, native)
            self.assertIn(rec['selected'], rec['choices'])
            for choice in rec['choices']:
                trial = raw.copy()
                struct.pack_into('<i', trial, pos, choice - 4 - start - pos)
                self.assertEqual(trial == native, choice == rec['selected'])
            begin = rec['finite_offset']
            self.assertEqual(finite[begin:begin+size], native)
        self.assertEqual((raw_count, controls), (7, 877))

    def test_map_entry_pairs_and_collection_helpers(self):
        from itertools import product
        from freeze_snapshot_115 import read_va

        packet = ROOT / 'research/work-items/RE-001-node115-l1map-pairs'
        report = json.loads((packet / 'linked-comparison.json').read_bytes())
        image = (ROOT / 'artifacts/node/115/hl-node').read_bytes()
        self.assertEqual(byte_progress.digest(image), report['target_sha256'])
        original = (packet / 'unlinked.bin').read_bytes()
        predicted = (packet / 'linked-code.bin').read_bytes()
        searched = (packet / 'finite-code.bin').read_bytes()
        helpers = (packet / 'helpers.bin').read_bytes()
        self.assertEqual((len(original), len(predicted), len(searched), len(helpers)),
                         (19203, 1744, 17459, 40139))
        rows = {q['start']: q for q in byte_progress.load_registry(ROOT, 'research/byte-windows.json')['windows']}
        destinations = set()
        unique = set()
        self.assertEqual(len(report['rejected']), 39)
        self.assertEqual(sorted(q['trials'] for q in report['rejected'] if q['trials']), [1, 16, 16])
        for rec in report['entries']:
            start, size, offset = rec['start'], rec['length'], rec['source_offset']
            raw = bytearray(original[offset:offset+size])
            self.assertEqual(byte_progress.digest(raw), rec['source_sha256'])
            choices = {pair for attempt in rec['attempts'] for pair in product(*attempt['choices'])}
            self.assertEqual(len(choices), rec['trials'])
            pair = tuple(f['destination'] for f in rec['fields'] if f['kind'] == 4)
            self.assertIn(pair, choices)
            destinations.update(pair)
            native = read_va(image, start, size)
            for field in rec['fields']:
                pos = field['offset']
                self.assertEqual(raw[pos:pos+4], bytes(4))
                struct.pack_into('<i', raw, pos, field['destination'] - start - pos - 4)
            self.assertEqual(raw, native)
            single = len(choices) == 1
            archive = predicted if single else searched
            self.assertEqual(archive[rec['offset']:rec['offset']+size], native)
            if single:
                unique.add(start)
                self.assertIsNone(rows[start]['relocations'])
                self.assertEqual(rows[start]['prior_candidate']['source']['body_sha256'], rec['source_sha256'])
            else:
                self.assertNotEqual(rows[start]['source']['path'], str((packet / 'linked-code.bin').relative_to(ROOT)))
                self.assertNotEqual(rows[start]['source']['path'], str((packet / 'finite-code.bin').relative_to(ROOT)))
            # Moving each operand separately defeats raw equality but passes the old masks.
            for field in rec['fields']:
                wrong = raw.copy()
                wrong[field['offset']] ^= 8
                self.assertNotEqual(wrong, native)
                self.assertTrue(byte_progress.compare(wrong, native, rec['fields'])['relocation_qualified'])
        self.assertEqual(unique, {0x2421970, 0x2422b70, 0x2423900, 0x4da5440, 0x4da66e0, 0x4da7750})
        self.assertEqual(destinations, {q['start'] for q in report['records']})
        self.assertEqual(len(destinations), 134)
        new = []
        for i, rec in enumerate(report['records']):
            start, offset = rec['start'], rec['source_offset']
            size = rec['end'] - start
            raw = helpers[offset:offset+size]
            native = read_va(image, start, size)
            self.assertEqual(byte_progress.digest(raw), rec['source_body_sha256'])
            self.assertEqual(byte_progress.digest(native), rec['target_sha256'])
            self.assertEqual(byte_progress.compare(raw, native, rec['relocations']), rec['comparison'])
            self.assertTrue(rec['comparison']['relocation_qualified'])
            damaged = bytes([raw[0] ^ 1]) + raw[1:]
            self.assertFalse(byte_progress.compare(damaged, native, rec['relocations'])['relocation_qualified'])
            unwind = rec['unwind']
            if 'lsda_bytes' in unwind:
                table = bytes.fromhex(unwind['lsda_bytes'])
                self.assertEqual(read_va(image, int(unwind['lsda'], 16), len(table)), table)
            row = rows[start]
            if row['id'].startswith('node115-l1map-alloc-'):
                earlier = row
                while 'prior_candidate' in earlier:
                    earlier = earlier['prior_candidate']
                self.assertEqual((earlier['id'], earlier['dependency']), (row['id'], 'rust-alloc'))
                self.assertEqual(earlier['source']['body_sha256'], byte_progress.digest(raw))
                self.assertEqual(earlier['relocations']['pointer'], ['records', i, 'relocations'])
                new.append(size)
        self.assertEqual((len(new), sum(new)), (48, 15300))

        # Check all 48 original helpers, plus nine additional insert_mut bodies.
        # A partial binding may leave only the original unresolved fields intact.
        checked = set()
        pending = set()
        for name, mode, count, mismatches in (
                ('queue-order', 'linked', 14, 0),
                ('helper-bindings', 'linked', 7, 0),
                ('helper-bindings', 'partial', 36, 370),
                ('queue-cleanups', 'linked', 20, 0),
                ('shared-dispatch', 'linked', 2, 0),
                ('tree-ownership', 'linked', 14, 0)):
            path = f'research/work-items/RE-002-node115-l1map-{name}-link'
            directory = ROOT / path
            plan = json.loads((directory / f'{mode}-comparison.json').read_bytes())
            self.assertEqual(plan['target_sha256'], report['target_sha256'])
            source = (directory / 'source-code.bin').read_bytes()
            code = (directory / f'{mode}-code.bin').read_bytes()
            self.assertEqual(len(plan['records']), count)
            unequal = 0
            for i, item in enumerate(plan['records']):
                start = item['start']
                current = rows[start]
                if 'partial_equal_bytes' in item:
                    self.assertIn(start, pending)
                    pending.remove(start)
                else:
                    self.assertNotIn(start, checked)
                    checked.add(start)
                if mode == 'partial':
                    pending.add(start)
                    current = current['prior_candidate']
                self.assertEqual(current['source']['path'], path + '/' + mode + '-code.bin')
                self.assertEqual(item.get('registered', True), start in destinations)
                pos, size = item.get('unlinked_offset', item['source_offset']), item['length']
                body = bytearray(source[pos:pos+size])
                self.assertEqual(byte_progress.digest(body), item['source_sha256'])
                remaining = []
                for field, dest in zip(item['fields'], item['bindings'], strict=True):
                    off, kind, addend, symbol = field
                    self.assertIn(kind, (2, 4, 9))
                    self.assertEqual(body[off:off+4], bytes(4))
                    if dest is None:
                        remaining.append(dict(offset=off, kind=kind, width=4, addend=addend, symbol=symbol))
                    else:
                        struct.pack_into('<i', body, off, dest + addend - start - off)
                native = read_va(image, start, size)
                self.assertEqual(body, code[item['offset']:item['offset']+size])
                self.assertEqual(current['source']['body_sha256'], byte_progress.digest(body))
                self.assertEqual(item.get('relocations', []), remaining)
                if mode == 'linked':
                    self.assertEqual(body, native)
                    self.assertIsNone(rows[start]['relocations'])
                else:
                    self.assertNotEqual(body, native)
                    self.assertTrue(byte_progress.compare(body, native, remaining)['relocation_qualified'])
                    self.assertEqual(current['relocations'], dict(
                        path=path + '/partial-comparison.json', pointer=['records', i, 'relocations']))
                    unequal += sum(x != y for x, y in zip(body, native, strict=True))
            self.assertEqual(unequal, mismatches)
        self.assertFalse(pending)
        self.assertEqual(len(checked & destinations), 48)
        for va in checked:
            self.assertIsNone(rows[va]['relocations'])
            self.assertEqual(rows[va]['source']['body_sha256'], rows[va]['target_body_sha256'])

    def test_occupied_replacement_cleanup_and_bindings(self):
        from freeze_snapshot_115 import read_va
        packet = ROOT / 'research/work-items/RE-001-node115-l1map-entries'
        report = json.loads((packet / 'linked-comparison.json').read_bytes())
        image = (ROOT / 'artifacts/node/115/hl-node').read_bytes()
        self.assertEqual(byte_progress.digest(image), report['target_sha256'])
        linked = (packet / 'linked-code.bin').read_bytes()
        before = (packet / 'unlinked.bin').read_bytes()
        records = {int(r['start'], 16): r for r in report['records']}
        self.assertEqual((len(records), len(before), len(linked)), (23, 2836, 2836))
        # The old V moves out. A failed queue check drops the incoming V at +16
        # for the shared owner and at +0 for the nested map.
        for va, pad, adjust, target in [(0x24252e0, 0xd5, b'\x48\x83\xc3\x10', 0x2438380),
                                        (0x24253e0, 0x8e, b'', 0x242ae90)]:
            rec = records[va]
            table = rec['unwind']
            lsda = bytes.fromhex(table['lsda_bytes'])
            self.assertEqual(read_va(image, int(table['lsda'], 16), len(lsda)), lsda)
            first = table['calls']['call_sites'][0]
            self.assertEqual((int(first['landing_pad'], 16), first['action']), (pad, 0))
            prefix = b'\x49\x89\xc6' + adjust + b'\x48\x89\xdf\xe8'
            self.assertEqual(read_va(image, va+pad, len(prefix)), prefix)
            field = va + pad + len(prefix)
            self.assertEqual(field + 4 + struct.unpack('<i', read_va(image, field, 4))[0], target)
        for start, rec in records.items():
            off, n = rec['offset'], rec['length']
            raw = bytearray(before[off:off+n])
            native = read_va(image, start, n)
            for f in rec['fields']:
                pos = f['offset']
                self.assertEqual(raw[pos:pos+4], bytes(4))
                struct.pack_into('<i', raw, pos, f['destination'] - start - pos - 4)
            self.assertEqual(bytes(raw), linked[off:off+n])
            self.assertEqual(bytes(raw), native)
            self.assertNotEqual(bytes(raw), read_va(image, start+1, n))
            if rec['near']:
                # Substituting another equally good standalone destructor breaks the caller.
                alt = next(p for p in rec['candidates'] if p != start)
                caller = records[rec['near']]
                o, length = caller['offset'], caller['length']
                wrong = bytearray(linked[o:o+length])
                pos, = [f['offset'] for f in caller['fields'] if f['destination'] == start]
                struct.pack_into('<i', wrong, pos, alt - rec['near'] - pos - 4)
                cmp = byte_progress.compare(bytes(wrong), linked[o:o+length], caller['fields'])
                self.assertTrue(cmp['relocation_qualified'])
                self.assertFalse(cmp['raw_equal'])

    def test_visitor_literal_addresses_and_negative_controls(self):
        from freeze_snapshot_115 import read_va, relative_relocations
        packet = ROOT / 'research/work-items/RE-001-node115-visitor-diagnostics'
        report = json.loads((packet / 'comparison.json').read_bytes())
        image = (ROOT / 'artifacts/node/115/hl-node').read_bytes()
        self.assertEqual(byte_progress.digest(image), report['target_sha256'])
        links = relative_relocations(image)
        linked = (packet / 'linked.bin').read_bytes()
        before = (packet / 'unlinked.bin').read_bytes()
        self.assertEqual((len(before), len(linked)), (2000, 2000))
        tables = set()
        for rec in report['records']:
            start, off = int(rec['start'], 16), rec['offset']
            native = read_va(image, start, 25)
            self.assertEqual(linked[off:off+25], native)
            addr = start + 18 + struct.unpack_from('<i', native, 14)[0]
            size = struct.unpack_from('<I', native, 19)[0]
            self.assertEqual(addr, int(rec['destination'], 16))
            self.assertEqual(read_va(image, addr, size), rec['text'].encode())
            for base in rec['vtables']:
                self.assertNotIn(base, tables)
                tables.add(base)
                self.assertEqual(links[int(base, 16)+24], start)
            wrong = bytearray(before[off:off+25])
            struct.pack_into('<i', wrong, 14, int(rec['wrong_destination'], 16) - start - 18)
            check = byte_progress.compare(bytes(wrong), native, [report['relocation']])
            self.assertTrue(check['relocation_qualified'])
            self.assertFalse(check['raw_equal'])
            self.assertEqual(check['raw_difference_offsets'], rec['wrong_mismatches'])
            wrong[19] ^= 1
            self.assertFalse(byte_progress.compare(bytes(wrong), native, [report['relocation']])['relocation_qualified'])
        self.assertEqual(len(tables), 251)

    def test_negative_controls_reject_non_relocation_byte_mutation(self):
        census_data = json.loads(
            (ROOT / 'research/work-items/RE-001-node115-first-party-byte-census/census.json').read_text(encoding='utf-8')
        )
        bodies = (ROOT / 'research/work-items/RE-001-node115-first-party-byte-census/bodies.bin').read_bytes()
        # Pick one zero-relocation raw-equal window and one relocation-qualified window
        raw_rec = next(r for r in census_data['records'] if r['raw_equal'] and not r['relocations'])
        rel_rec = next(r for r in census_data['records'] if r['relocations'])
        for rec in (raw_rec, rel_rec):
            src = bytearray(bodies[rec['source_offset']:rec['source_offset'] + rec['bytes']])
            masked = set()
            for row in rec['relocations']:
                masked.update(range(row['offset'], row['offset'] + row['width']))
            unmasked_idx = next(i for i in range(len(src)) if i not in masked)
            mutated = bytes(src[:unmasked_idx]) + bytes([src[unmasked_idx] ^ 0xff]) + bytes(src[unmasked_idx + 1:])
            cmp = byte_progress.compare(mutated, bytes(src), rec['relocations'])
            self.assertFalse(cmp['relocation_qualified'])
            self.assertIn(unmasked_idx, cmp['non_relocation_difference_offsets'])


if __name__ == '__main__':
    unittest.main()
