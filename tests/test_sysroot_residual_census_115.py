"""Checks for RE-002-node115-sysroot-residual-census that need no local Rust toolchain."""
import bisect
import hashlib
import json
import re
import struct
import sys
import tomllib
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-002-node115-sysroot-residual-census'
sys.path.insert(0, str(ROOT / 'tools'))
import byte_progress  # noqa: E402
from elf_index import sections  # noqa: E402

PEERS = PACKET.parent / 'RE-002-node115-sysroot-peer-relocations'
NODE = ROOT / 'artifacts/node/115/hl-node'
RUSTC = b'/rustc/59807616e1fa2540724bfbac14d7976d7e4a3860/library/'
STD_DEPS = b'/rust/deps/'
JEMALLOC = {'_rjem_malloc', '_rjem_realloc', '_rjem_sdallocx'}
PREFIX = 'node115-rsc-'
DEPENDENCIES = {'rust-core', 'rust-alloc', 'rust-std'}
POSITIVE = ('code-equal', 'data-equal', 'external-unresolved')
VENDORED = {'hashbrown', 'gimli', 'addr2line', 'object', 'miniz_oxide', 'adler2', 'memchr', 'cfg_if', 'rustc_demangle'}


def sha(data):
    return hashlib.sha256(data).hexdigest()


class SysrootResidualCensus115Tests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.node = NODE.read_bytes()
        cls.secs = sections(cls.node)
        cls.census = json.loads((PACKET / 'census.json').read_text())
        cls.blob = (PACKET / 'bodies.bin').read_bytes()
        cls.registry = byte_progress.load_registry(ROOT)

    def read(self, va, n):
        for s in self.secs:
            if s['flags'] & 2 and s['type'] != 8 and s['address'] <= va and va + n <= s['address'] + s['size']:
                off = s['offset'] + va - s['address']
                return self.node[off:off + n]
        raise AssertionError(f'unmapped {va:#x}')

    def test_manifest_covers_every_harness_file(self):
        rows = [l.split('  ', 1) for l in (PACKET / 'MANIFEST.sha256').read_text().splitlines() if l.strip()]
        names = {r for _, r in rows}
        for required in ('README.md', 'build.sh', 'census.py', 'census.json', 'bodies.bin'):
            self.assertIn(required, names)
        harness_files = {str(p.relative_to(PACKET)) for p in (PACKET / 'harnesses').rglob('*') if p.is_file()}
        self.assertTrue(harness_files)
        self.assertEqual(harness_files - names, set())
        for digest, rel in rows:
            self.assertEqual(sha((PACKET / rel).read_bytes()), digest, rel)

    def test_harness_descriptions(self):
        built = set(self.census['summary']['templates_considered'])
        for path in sorted((PACKET / 'harnesses').glob('*/HARNESS.json')):
            h = json.loads(path.read_text())
            self.assertEqual(h['name'], path.parent.name)
            self.assertIn(h['bin_crate'], h['harness_crates'])
            self.assertTrue((path.parent / 'Cargo.lock').is_file(), h['name'])
            self.assertIn(h['name'], built)
            ws = tomllib.loads((path.parent / 'Cargo.toml').read_text())
            names = {tomllib.loads((path.parent / m / 'Cargo.toml').read_text())['package']['name']
                     for m in ws['workspace']['members']}
            self.assertEqual(set(h['harness_crates']), names, h['name'])
            for m in ws['workspace']['members']:
                roots = [r for r in (path.parent / m / 'src/lib.rs', path.parent / m / 'src/main.rs') if r.is_file()]
                self.assertTrue(roots, m)
                for root in roots:
                    self.assertIn('#![forbid(unsafe_code)]', root.read_text(), root)

    def peer_snapshot(self):
        # The independent JSON path probe completes the second reference
        # in one peer result. Still replay both historical candidates.
        splits = {}
        for name, count in [('residual-splits', 42), ('residual-cleanup-splits', 36),
                            ('residual-entries', 48), ('residual-bulk', 36),
                            ('residual-navigation', 35), ('residual-sequences', 79),
                            ('residual-collect', 88), ('residual-sort', 181),
                            ('residual-builders', 93), ('residual-containers', 152),
                            ('residual-folds', 94)]:
            packet = PACKET.parent / ('RE-002-node115-hashbrown-' + name + '-link')
            rows = json.loads((packet / 'linked-comparison.json').read_bytes())['records']
            self.assertEqual(len(rows), count)
            for row in rows:
                self.assertNotIn(row['id'], splits)
                splits[row['id']] = (row, str((packet / 'linked-comparison.json').relative_to(ROOT)))
        for w in self.registry['windows']:
            if w['id'] == 'node115-gossip-dep-child-status-5135900':
                # The queue iterator completed the intermediate gossip candidate.
                self.assertEqual(w['evidence'], 'research/work-items/'
                                 'RE-012-node115-peer-response-queue/tree-next-link/offline.log')
                self.assertEqual(w['source']['body_sha256'], w['target_body_sha256'])
                self.assertIsNone(w['relocations'])
                w = w.copy()
                w.update(w.pop('prior_candidate'))
                self.assertEqual(w['prior_candidate']['id'], 'node115-rsc-5135900')
                self.assertEqual(w['source']['body_sha256'], w['prior_candidate']['source']['body_sha256'])
            if w['start'] in {0x246e590, 0x2470e10, 0x2474870}:
                self.assertEqual(w['evidence'], 'research/work-items/RE-001-node115-upper-l1map-drop-variants/'
                                 'tail-bindings/child-order/offline.log')
                prior = w['prior_candidate']
                for key in ('id', 'start', 'end', 'dependency', 'component', 'target_body_sha256'):
                    self.assertEqual(prior[key], w[key])
                self.assertEqual(w['source']['body_sha256'], w['target_body_sha256'])
                self.assertIsNone(w['relocations'])
                self.assertTrue(prior['relocations'])
                w = prior
            if w['id'] in splits:
                record, path = splits.pop(w['id'])
                if w['id'] == 'node115-rsc-2486360':
                    # RE-012 stores only changed fields of the same import candidate.
                    path = 'research/work-items/RE-012-node115-peer-response-queue/append-link/offline.log'
                    older = w.copy()
                    older.update(older.pop('prior_candidate'))
                    w = dict(w, prior_candidate=older)
                prior = w['prior_candidate']
                for key in ('id', 'label', 'start', 'end', 'dependency', 'component', 'target_body_sha256'):
                    self.assertEqual(prior[key], w[key])
                self.assertEqual(w['evidence'], path)
                self.assertEqual(w['source']['body_sha256'], record['sha256'])
                self.assertEqual(w['target_body_sha256'], record['sha256'])
                self.assertIsNone(w['relocations'])
                self.assertTrue(prior['relocations'])
                yield prior
            elif w['id'] == 'node115-rsc-5c5f2a0':
                prior = w['prior_candidate']
                for key in ('id', 'label', 'start', 'end', 'dependency', 'target_body_sha256'):
                    self.assertEqual(prior[key], w[key])
                self.assertEqual(w['source']['body_sha256'], w['target_body_sha256'])
                self.assertIsNone(w['relocations'])
                self.assertEqual(w['evidence'], 'research/work-items/'
                                 'RE-002-node115-json-error-path-link/linked-comparison.json')
                self.assertEqual(prior['evidence'], str((PEERS / 'comparison.json').relative_to(ROOT)))
                yield prior
            else:
                yield w
        self.assertFalse(splits)

    def test_windows_registered_and_qualified(self):
        records = self.census['records']
        self.assertEqual(sha(self.blob), self.census['bodies']['sha256'])
        self.assertEqual(len(self.blob), self.census['bodies']['bytes'])
        self.assertEqual(self.census['summary']['windows'], len(records))
        rows = {w['start']: w for w in self.peer_snapshot() if w['id'].startswith(PREFIX)}
        # Several source builds cover the same FDE. Check this packet's
        # candidate even where the registry counts a different build.
        shared = []
        for w in self.peer_snapshot():
            # Later insertions can retain two or three versions of a map
            # helper above its original residual-census candidate.
            while 'id' in w.get('prior_candidate', {}):
                earlier = w['prior_candidate']
                if earlier['id'].startswith('node115-rsc-'):
                    shared.append(w)
                    break
                if w['evidence'] not in (
                    'research/work-items/RE-002-i3929-sysroot-peer-relocations/comparison.json',
                    'research/work-items/RE-002-node115-hashbrown-map-splits-link/linked-comparison.json',
                ):
                    break
                for field in ('id', 'start', 'end', 'target_body_sha256', 'dependency'):
                    self.assertEqual(w[field], earlier[field])
                w = earlier
        self.assertEqual(len(shared), 148)
        same_id = {w['start'] for w in shared if w['id'] == w['prior_candidate']['id']}
        self.assertEqual(same_id, {0x5ce7d70, 0x5ce8660, 0x5cf3570, 0x5cf7b10, 0x5cf7cb0,
                                   0x5cf8130, 0x5cf84c0, 0x5cf89c0, 0x5cf8bc0, 0x5cfc3e0})
        for active in shared:
            prior = active['prior_candidate']
            if active['start'] in same_id:
                self.assertEqual(rows[active['start']], active)
                self.assertEqual(active['dependency'], prior['dependency'])
                self.assertNotEqual(active['source']['body_sha256'], prior['source']['body_sha256'])
            else:
                self.assertNotIn(active['start'], rows)
            for field in ('start', 'end', 'target_body_sha256'):
                self.assertEqual(active[field], prior[field])
            rows[active['start']] = prior
        # RE-012 bound the last relocation fields in nine overlapping
        # transport bodies. The registry omits the mask for exact matches.
        transport = {0x475f000, 0x47803a0, 0x4780400, 0x4780840, 0x47808f0,
                     0x4783020, 0x4783080, 0x47831e0, 0x4783390}
        proof = 'research/work-items/RE-012-i3911-transport-bound-relocations/comparison.json'
        linked = [w for w in shared if w.get('relocations') is None]
        self.assertEqual({w['start'] for w in linked if w['evidence'] == proof}, transport)
        self.assertEqual({w['start'] for w in linked},
                         {0x5cdd0d0, 0x5cdd130, 0x5cdd190, 0x5cef8e0} | same_id | transport)
        for active in linked:
            self.assertEqual(active['source']['body_sha256'], active['target_body_sha256'])
        # Check the unlinked census against the archived original entries.
        # The placed bytes and all residual field lists are checked separately.
        previous = json.loads((PEERS / 'previous.json').read_bytes())
        self.assertEqual(len(previous), 1870)
        for i, prior in enumerate(previous):
            active = rows[prior['start']]
            self.assertEqual(active['prior_candidate'], {
                'path': str((PEERS / 'previous.json').relative_to(ROOT)), 'pointer': [i]})
            for key in ('id', 'label', 'component', 'dependency', 'target', 'start', 'end', 'target_body_sha256'):
                self.assertEqual(active[key], prior[key])
            rows[prior['start']] = prior
        # External bindings place a separate set of compiler sections.
        imports = PACKET.parent / 'RE-002-node115-sysroot-imports-link' / 'previous.json'
        unlinked = json.loads(imports.read_bytes())
        self.assertEqual(len(unlinked), 1070)
        for i, prior in enumerate(unlinked):
            active = rows[prior['start']]
            self.assertEqual(active['prior_candidate'], {
                'path': str(imports.relative_to(ROOT)), 'pointer': [i]})
            for key in ('id', 'label', 'component', 'dependency', 'target', 'start', 'end', 'target_body_sha256'):
                self.assertEqual(active[key], prior[key])
            rows[prior['start']] = prior
        self.assertEqual(sorted(rows), [r['start'] for r in records])
        for i, r in enumerate(records):
            w = rows[r['start']]
            self.assertIn(r['dependency'], DEPENDENCIES)
            self.assertEqual((w['end'], w['dependency']), (r['end'], r['dependency']))
            self.assertEqual(w['relocations'], {'path': str(PACKET.relative_to(ROOT) / 'census.json'),
                                                'pointer': ['records', i, 'relocations']})
            n = r['end'] - r['start']
            body = self.blob[r['source_offset']:r['source_offset'] + n]
            self.assertEqual(sha(body), r['source_body_sha256'])
            target = self.read(r['start'], n)
            self.assertEqual(sha(target), r['target_body_sha256'])
            cmp = byte_progress.compare(body, target, r['relocations'])
            self.assertTrue(cmp['relocation_qualified'], hex(r['start']))
            self.assertFalse(any('MISMATCH' in k for k in r['link_outcomes']), hex(r['start']))
            self.assertNotIn('code-callee-differs', r['link_outcomes'], hex(r['start']))
            positive = sum(r['link_outcomes'].get(k, 0) for k in POSITIVE)
            self.assertEqual(r['positive_references'], positive)
            self.assertGreaterEqual(positive, 1 if n >= 64 else 2, hex(r['start']))
            self.assertGreaterEqual(n, 32)
            if n < 64:
                self.assertNotIn('::ptr::drop_in_place::<', r['demangled'], hex(r['start']))
            self.assertNotIn('standin', r['demangled'].split('drop_in_place::<', 1)[-1]
                             if 'drop_in_place::<' in r['demangled'] else '', hex(r['start']))

    def test_sysroot_peer_predictions(self):
        """Reconstruct the relative operands from separate FDEs and compare the complete output."""
        report = json.loads((PEERS / 'comparison.json').read_bytes())
        source = (PEERS / 'placed.bin').read_bytes()
        rejected = (PEERS / 'rejected.bin').read_bytes()
        previous = json.loads((PEERS / 'previous.json').read_bytes())
        self.assertEqual(sha(source), report['placed_sha256'])
        self.assertEqual(sha(rejected), report['rejected_sha256'])
        self.assertEqual(sha(self.node), report['target_sha256'])
        self.assertEqual(sha(self.blob), report['unlinked_sha256'])
        self.assertEqual(sha((PACKET / 'census.json').read_bytes()), report['census_sha256'])
        for name in ('previous.json', 'comparison.json', 'placed.bin'):
            path = str((PEERS / name).relative_to(ROOT))
            self.assertEqual(sha((PEERS / name).read_bytes()), self.registry['evidence_sha256'][path])
        originals = {r['start']: r for r in self.census['records']}
        live = {w['start']: w for w in self.peer_snapshot() if w['id'].startswith(PREFIX)}
        measured = {r['start'] for r in report['records']}
        self.assertEqual(len(measured), 1889)
        self.assertEqual(len(report['records']), len(measured))
        self.assertEqual(report['region_cuts'], [0x2e00000, 0x4700000])

        def region(a):
            return bisect.bisect_right(report['region_cuts'], a)

        witnesses = {}
        shapes = {}
        for a, _fde, digest, refs in report['witnesses']:
            self.assertNotIn(a, measured)
            self.assertNotIn(a, witnesses)
            row = originals[a]
            target = self.read(a, row['end'] - a)
            self.assertEqual(sha(target), digest)
            fields = row['relocations']
            shape = (row['source_body_sha256'], tuple((f['offset'], f['kind'], f['addend']) for f in fields))
            shapes.setdefault(shape, []).append(a)
            witnesses[a] = []
            for f in fields:
                i = f['offset']
                delta = int.from_bytes(target[i:i+4], 'little', signed=True)
                witnesses[a].append(a + i + delta - f['addend'])
            self.assertEqual(refs, witnesses[a])
        self.assertEqual(len(witnesses), 1326)

        # Infer every region mapping independently, including conflicting alternatives.
        lookup = {}
        for (_, fields), members in shapes.items():
            for a in members:
                for b in members:
                    if region(a) == region(b):
                        continue
                    for (off, kind, _), x, y in zip(fields, witnesses[a], witnesses[b], strict=True):
                        key = region(a), region(b), kind, x
                        lookup.setdefault(key, {}).setdefault(y, []).append([a, b, off])
        self.assertEqual(report['translations'], [
            [list(k), [[v, sorted(entries)] for v, entries in sorted(row.items())]]
            for k, row in sorted(lookup.items())])

        offset = rejected_offset = registered = exact = gained = fixed = total_exact = 0
        for index, record in enumerate(report['records']):
            a, b = record['start'], record['peer']
            row = originals[a]
            n = row['end'] - a
            fields = row['relocations']
            shape = (row['source_body_sha256'], tuple((f['offset'], f['kind'], f['addend']) for f in fields))
            self.assertIn(b, shapes[shape])
            self.assertEqual(b, min(shapes[shape], key=lambda addr: (region(a) != region(addr), abs(addr-a), addr)))
            target = self.read(a, n)
            self.assertEqual(sha(target), record['target_body_sha256'])
            raw = self.blob[row['source_offset']:row['source_offset'] + n]
            self.assertEqual(sha(raw), record['unlinked_sha256'])
            trial, kept, residual = bytearray(raw), bytearray(raw), []
            for f, x, predicted in zip(fields, witnesses[b], record['destinations'], strict=True):
                i = f['offset']
                options = lookup.get((region(b), region(a), f['kind'], x), {})
                dest = next(iter(options)) if len(options) == 1 else (a if x == b else x)
                self.assertEqual(predicted, dest)
                delta = dest - (a+i) + f['addend']
                trial[i:i+4] = delta.to_bytes(4, 'little', signed=True)
                if target[i:i+4] == trial[i:i+4]:
                    kept[i:i+4] = trial[i:i+4]
                    self.assertNotEqual((delta+8).to_bytes(4, 'little', signed=True), target[i:i+4])
                    fixed += 1
                else:
                    residual.append(f)
            self.assertEqual(sha(trial), record['trial_sha256'])
            self.assertEqual(record['relocations'], residual)
            self.assertEqual(kept, source[offset:offset+n])
            self.assertEqual(record['source_offset'], offset)
            self.assertEqual(sha(kept), record['source_body_sha256'])
            for candidate, key in ((trial, 'trial_difference_offsets'), (kept, 'raw_difference_offsets')):
                self.assertEqual([i for i in range(n) if target[i] != candidate[i]], record[key])
            if residual:
                self.assertEqual(record['rejected_offset'], rejected_offset)
                self.assertEqual(trial, rejected[rejected_offset:rejected_offset+n])
                rejected_offset += n
            else:
                self.assertIsNone(record['rejected_offset'])
                self.assertEqual(kept, target)
                exact += 1
                total_exact += n
            before = sum(u == v for u, v in zip(raw, target, strict=True))
            after = sum(u == v for u, v in zip(kept, target, strict=True))
            self.assertEqual((before, after), (record['before_raw_equal_bytes'], record['raw_equal_bytes']))
            gained += after - before
            w = live[a]
            if after > before:
                self.assertEqual(record['prior_index'], registered)
                self.assertEqual(previous[registered]['start'], a)
                self.assertEqual(w['source']['offset'], offset)
                self.assertEqual(w['source']['body_sha256'], sha(kept))
                self.assertEqual(w['source']['path'], str((PEERS / 'placed.bin').relative_to(ROOT)))
                self.assertEqual(w['evidence'], str((PEERS / 'comparison.json').relative_to(ROOT)))
                self.assertEqual(w['relocations'], {'path': w['evidence'], 'pointer': ['records', index, 'relocations']}
                                 if residual else None)
                registered += 1
            else:
                self.assertIsNone(record['prior_index'])
                self.assertEqual(w['source']['body_sha256'], sha(raw))
            offset += n
        self.assertEqual((offset, rejected_offset), (len(source), len(rejected)))
        self.assertEqual((registered, exact, total_exact, fixed, gained), (1870, 880, 437858, 14008, 54516))

    def test_residual_verdicts_agree_with_census_and_registry(self):
        first = json.loads((PACKET / 'review-verdicts.json').read_text())
        second = json.loads((PACKET / 'residual-verdicts.json').read_text())['fdes']
        matched = {r['start']: r for r in self.census['records']}
        covered = sorted((w['start'], w['end']) for w in self.registry['windows'] if w['target'] == 'node115')
        starts = [a for a, _ in covered]
        by_id = {w['id']: w for w in self.registry['windows']}

        later = {}
        by_start = {w['start']: w for w in self.registry['windows']}

        def is_covered(va):
            i = bisect.bisect_right(starts, va) - 1
            return i >= 0 and covered[i][0] <= va < covered[i][1]
        for va, v in second.items():
            self.assertIn(first[va], ('plausible', 'undetermined'), va)
            self.assertIn(v['verdict'], ('std', 'non-sysroot', 'undetermined'), va)
            self.assertTrue(v['evidence'], va)
            if v['verdict'] == 'std' and 'window' in v:
                w = by_id[v['window']]
                self.assertEqual((w['start'], w['dependency']), (int(va, 16), v['dependency']), va)
                self.assertIn(w['dependency'], DEPENDENCIES, va)
            elif v['verdict'] == 'std':
                r = matched[int(va, 16)]
                self.assertEqual((v['harness'], v['dependency']), (r['harness'], r['dependency']), va)
            else:
                self.assertNotIn(int(va, 16), matched, va)
                # Subsequent storage and Foundation builds resolved some
                # previously uncovered FDEs. Verify their exact target bodies
                # without changing the original classification. 7 more were
                # covered by RE-001-node115-upper-twins masked-twin windows.
                start = int(va, 16)
                if is_covered(start):
                    w = by_start[start]
                    self.assertFalse(w['id'].startswith(PREFIX))
                    self.assertEqual(sha(self.read(start, w['end'] - start)), w['target_body_sha256'])
                    later[va] = w['id']
        # RE-004 independently identified the reward iterator alongside
        # the seven upper-half twins and the original 54 later placements.
        self.assertEqual({int(k, 16) for k, v in later.items() if v == 'node115-fees-reward-rows-4506370'},
                         {0x4506370})
        twins = {0x15609d0, 0x1ce7770, 0x1d14ba0, 0x1d311a0, 0x1d375c0, 0x26d6650, 0x26d6dc0,
                 0x3587ff0, 0x3705490, 0x3706300, 0x3706b40, 0x3709aa0, 0x4546d80, 0x57ea380}
        self.assertEqual({int(va, 16): uid for va, uid in later.items()
                          if uid.startswith('node115-fde-twin-')},
                         {va: f'node115-fde-twin-{va:x}' for va in twins})
        # b6a6687bd (foundation, #3906) later registered a lower-half
        # dependency twin at one more census VA.
        deptwins = {0x1d37f40}
        self.assertEqual({int(va, 16): uid for va, uid in later.items()
                          if uid.startswith('node115-fde-deptwin-')},
                         {va: f'node115-fde-deptwin-{va:x}' for va in deptwins})
        # RE-002 dependency copies and the #3929 sysroot sort census
        # cover 27 further historical residuals without changing verdicts.
        copies = {
            0x29493a0, 0x2949440, 0x2949760, 0x2cecea0, 0x2cecf40, 0x2ced260,
            0x355d070, 0x3d39850, 0x3d39b70, 0x3d39c10, 0x454b6a0, 0x4cb0b80,
            0x5131e70, 0x5132190, 0x51ef230, 0x5257680, 0x5257a40, 0x543b2a0,
            0x543b5c0, 0x567b710, 0x567ba30, 0x57ee8c0, 0x5ba7900, 0x5ba7c20,
        }
        sort_census = {0x14d8680, 0x424f3c0, 0x42edcb0}
        # The root sets, staking decoders and priority range add 20 further observations.
        roots = {
            0x45070f0, 0x4507490, 0x450eda0, 0x450f180, 0x450f510, 0x450f8a0,
            0x450fc30, 0x450ffc0, 0x45103a0, 0x4510730, 0x4510ac0, 0x4510ea0,
            0x4511280, 0x4511660, 0x4511a40, 0x4511e20, 0x4512200,
        }
        additions = {
            'node115-deps-wave-copies-': copies,
            'node115-i3929-sv-': sort_census,
            'node115-fp-elf-root-set-': roots,
            'node115-alt-decode2-': {0x1d0dc30, 0x4d10080},
            'node115-re006-prange-': {0x4e188f0},
        }
        for prefix, addresses in additions.items():
            self.assertEqual({int(va, 16): uid for va, uid in later.items() if uid.startswith(prefix)},
                             {va: f'{prefix}{va:x}' for va in addresses})
        self.assertEqual(len(later), 62 + len(twins) + len(deptwins) + sum(map(len, additions.values())))
        counts = {k: sum(v['verdict'] == k for v in second.values()) for k in ('std', 'non-sysroot', 'undetermined')}
        self.assertEqual(counts, {'std': 1008, 'non-sysroot': 376, 'undetermined': 805})

    def test_tls_offsets_consistent_and_in_segment(self):
        phoff, = struct.unpack_from('<Q', self.node, 0x20)
        phentsize, phnum = struct.unpack_from('<HH', self.node, 0x36)
        tls = [struct.unpack_from('<IIQQQQQQ', self.node, phoff + i * phentsize) for i in range(phnum)]
        memsz, align = next((p[6], p[7]) for p in tls if p[0] == 7)
        size = -(-memsz // align) * align
        by_symbol, by_offset = {}, {}
        for r in self.census['records']:
            target = self.read(r['start'], r['end'] - r['start'])
            rows = sorted((x['offset'], x['kind'], x['addend']) for x in r['relocations'] if x['kind'] in (22, 23))
            self.assertEqual(rows, sorted((t['offset'], t['kind'], t['addend']) for t in r['tls']))
            for t in r['tls']:
                field, = struct.unpack_from('<i', target, t['offset'])
                self.assertEqual(field, t['tpoff'] + t['addend'] + (4 if t['kind'] == 22 else 0))
                self.assertTrue(-size <= t['tpoff'] < 0)
                by_symbol.setdefault(t['symbol'], set()).add(t['tpoff'])
                by_offset.setdefault(t['tpoff'], set()).add(t['symbol'])
        self.assertTrue(all(len(v) == 1 for v in by_symbol.values()), by_symbol)
        self.assertTrue(all(len(v) == 1 for v in by_offset.values()), by_offset)
        # The summary also holds offsets seen only in callees that the differing-callee gate compares.
        summary = self.census['summary']['tls_offsets']
        self.assertLessEqual({k: next(iter(v)) for k, v in by_symbol.items()}.items(), summary.items())
        self.assertEqual(len(set(summary.values())), len(summary))
        self.assertTrue(all(-size <= v < 0 for v in summary.values()))

    def test_tpoff32_is_a_plain_field(self):
        source = bytes.fromhex('64488b042500000000c3')
        target = bytes.fromhex('64488b0425f8fbffffc3')
        row = {'offset': 5, 'kind': 23, 'width': 4, 'addend': 0}
        self.assertTrue(byte_progress.compare(source, target, [row])['relocation_qualified'])
        self.assertFalse(byte_progress.compare(source, target[:4] + b'\x8c' + target[5:], [row])['relocation_qualified'])
        with self.assertRaises(Exception):
            byte_progress.compare(source, target, [dict(row, relaxation='gottpoff-ie-le')])

    def test_windows_do_not_overlap(self):
        spans = sorted((w['start'], w['end'], w['id']) for w in self.registry['windows'] if w['target'] == 'node115')
        for (a, b, x), (c, d, y) in zip(spans, spans[1:]):
            if x.startswith(PREFIX) or y.startswith(PREFIX):
                self.assertLessEqual(b, c, (x, y))
        sib = json.loads((ROOT / 'research/work-items/RE-002-node115-btree-layout-census/sibling-claims.json').read_text())
        claims = sorted((w['start'], w['end']) for w in sib['windows'] if w['target'] == 'node115')
        for r in self.census['records']:
            self.assertFalse(any(a < r['end'] and r['start'] < b for a, b in claims), hex(r['start']))

    def test_referenced_locations_are_sysroot(self):
        """Every panic Location a matched #115 function takes the address of is rustc library or std's vendored deps."""
        rela = next(s for s in self.secs if s['name'] == '.rela.dyn')
        relative = {}
        for p in range(rela['offset'], rela['offset'] + rela['size'], 24):
            off, info, add = struct.unpack_from('<QQq', self.node, p)
            if info & 0xffffffff == 8:
                relative[off] = add
        checked = 0
        for r in self.census['records']:
            body = self.read(r['start'], r['end'] - r['start'])
            deps = False
            for i in range(1, len(body) - 3):
                if body[i - 1] & 0xc7 != 0x05:
                    continue
                tgt = r['start'] + i + 4 + struct.unpack_from('<i', body, i)[0]
                if tgt not in relative:
                    continue
                try:
                    length, line, col = struct.unpack('<QII', self.read(tgt + 8, 16))
                    path = self.read(relative[tgt], length) if 3 < length < 400 else b''
                except AssertionError:
                    continue
                if path.endswith(b'.rs') and 0 < line < 200000:
                    self.assertTrue(path.startswith(RUSTC) or path.startswith(STD_DEPS), (hex(r['start']), path))
                    deps = deps or path.startswith(STD_DEPS)
                    checked += 1
            head = r['demangled'].lstrip('<')
            if head.startswith('core::ptr::drop_in_place::<'):
                head = head.split('drop_in_place::<', 1)[1].lstrip('<(&*[ ')
            if head.split('::', 1)[0] in VENDORED:
                self.assertTrue(deps, f"{r['start']:#x}: std-vendored crate code needs a /rust/deps/ Location")
        self.assertGreater(checked, 100)

    def test_names_root_in_sysroot_crates(self):
        """The recorded (hash-stripped) names root every path in a sysroot crate or a harness stand-in."""
        roots = re.compile(r'(?:^|[<(\[,&*\s])(?:dyn |mut |const )*([A-Za-z_][A-Za-z0-9_]*)::')
        sysroot = {'core', 'alloc', 'std', 'panic_unwind', 'panic_abort', 'unwind', 'std_detect', 'rustc_demangle',
                   'gimli', 'addr2line', 'object', 'miniz_oxide', 'adler2', 'memchr', 'hashbrown', 'cfg_if',
                   '__rustc'}
        harness = set()
        for path in (PACKET / 'harnesses').glob('*/HARNESS.json'):
            harness |= set(json.loads(path.read_text())['harness_crates'])
        for r in self.census['records']:
            for m in roots.finditer(r['demangled']):
                crate = m.group(1)
                if crate in harness:
                    self.assertTrue(r['demangled'][m.end():].startswith('standin::'), r['demangled'])
                else:
                    # a path's first segment follows a delimiter; inner segments follow '::'
                    self.assertIn(crate, sysroot, r['demangled'])

    def test_external_symbols_are_registered_jemalloc(self):
        labels = {w['start']: w['label'].split()[-1] for w in self.registry['windows'] if w['target'] == 'node115'}
        ext = self.census['summary']['external_symbols']
        self.assertTrue(set(ext) <= JEMALLOC)
        for name, addr in ext.items():
            self.assertEqual(labels[int(addr, 16)], name)


if __name__ == '__main__':
    unittest.main()
