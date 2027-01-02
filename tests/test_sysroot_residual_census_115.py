"""Checks for RE-002-node115-sysroot-residual-census that need no local Rust toolchain."""
import bisect
import csv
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
from fde_extents import eh_frame_records  # noqa: E402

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

LAYOUTS = 'research/work-items/RE-002-node115-hashbrown-btree-remove-layouts/'
TRYFROMINT = 'research/work-items/RE-002-node115-anyhow-tryfromint-drops/'
WAVE2 = 'research/work-items/RE-002-i3929-harness-same-extent-wave2/census.json'

class SysrootResidualCensus115Tests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.node = NODE.read_bytes()
        if sha(cls.node) != 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301':
            raise AssertionError('wrong node #115 digest')
        cls.secs = sections(cls.node)
        cls.census = json.loads((PACKET / 'census.json').read_text())
        cls.blob = (PACKET / 'bodies.bin').read_bytes()
        cls.registry = byte_progress.load_registry(ROOT)
        cls.live = {w['start']: w for w in cls.registry['windows'] if w['target'] == 'node115'}
        cls.archives = {}

    def history(self, start):
        """The live row at `start` and the rows it replaced, newest first, all for the same #115 bytes.

        Later packets keep putting rows on top. A check finds the row it is about here instead of expecting it live.
        """
        self.assertTrue(start in self.live, f'no registry row at {start:#x}')
        rows = [self.live[start]]
        while rows[-1].get('prior_candidate') is not None:
            row, prior = rows[-1], rows[-1]['prior_candidate']
            if prior.keys() == {'path', 'pointer'}:     # kept in an archive of the packet that replaced it
                if prior['path'] not in self.archives:
                    self.archives[prior['path']] = json.loads(self.pinned_bytes(prior['path']))
                [index] = prior['pointer']
                prior = self.archives[prior['path']][index]
            elif 'id' not in prior:                     # RE-012 stores only the changed fields
                prior = {**{k: v for k, v in row.items() if k != 'prior_candidate'}, **prior}
            for key in ('target', 'start', 'end', 'target_body_sha256'):
                self.assertEqual(prior[key], row[key], (row['id'], key))
            rows.append(prior)
        return rows

    def layer(self, start, evidence):
        """The one row at `start` with this evidence (a file, or a packet folder), and the row it replaced."""
        rows = self.history(start)
        found = [i for i, w in enumerate(rows) if w['evidence'].startswith(evidence)]
        self.assertEqual(len(found), 1, (hex(start), evidence))
        return rows[found[0]], (rows + [None])[found[0] + 1]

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
        harness_files = {str(p.relative_to(PACKET)) for p in sorted((PACKET / 'harnesses').rglob('*')) if p.is_file()}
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

    def pinned_bytes(self, name):
        path = (ROOT / name).resolve()
        self.assertTrue(path.is_relative_to(ROOT))
        digest = self.registry['evidence_sha256'][name]
        raw = path.read_bytes()
        self.assertEqual(sha(raw), digest, name)
        return raw

    def check_placement(self, w, differences=(), *, raw_bytes=None):
        # A later registry entry can be an unmatched equal-extent candidate.
        # Reproduce the exact residual offsets instead of crediting its ID.
        self.assertEqual(w['target'], 'node115')
        source = w['source']
        self.assertIn(source['encoding'], ('binary', 'hex'))
        blob = self.pinned_bytes(source['path'])
        if source['encoding'] == 'hex':
            blob = bytes.fromhex(blob.decode('ascii'))
        off = source.get('offset', 0)
        size = w['end'] - w['start']
        self.assertGreaterEqual(off, 0)
        self.assertEqual(source.get('length', size), size)
        body = blob[off:off + size]
        self.assertEqual((len(body), sha(body)), (size, source['body_sha256']), w['id'])
        target = self.read(w['start'], size)
        self.assertEqual(sha(target), w['target_body_sha256'])
        fields = w.get('relocations')
        if fields is None:
            self.assertFalse(differences)
            self.assertEqual(body, target, w['id'])
            return True
        evidence = json.loads(self.pinned_bytes(fields['path']))
        rel = evidence
        for key in fields['pointer']:
            rel = rel[key]
        result = byte_progress.compare(body, target, rel)
        self.assertEqual(result['non_relocation_difference_offsets'], list(differences), w['id'])
        self.assertEqual(result['relocation_qualified'], not differences)
        if raw_bytes is not None:
            self.assertEqual(result['raw_equal_bytes'], raw_bytes)
        if differences:
            record = evidence['records'][fields['pointer'][1]]
            self.assertEqual(record['id'], w['id'])
            self.assertEqual(record['source_body_sha256'], source['body_sha256'])
            for key in ('bytes', 'raw_equal_bytes', 'equal_non_relocation_bytes', 'relocation_qualified'):
                self.assertEqual(result[key], record[key])
        return result['raw_equal']

    def check_tryfromint_rematch(self, start, differences):
        # c97f30b8dd (#11389, RE-002-node115-anyhow-tryfromint-drops) replaced the
        # hse2 rows at 0x2a018e0 and 0x2a01f70 with object_drop::<TryFromIntError>
        # rebuilds under new IDs and dropped the old rows. Replay the original
        # wave2 candidate from its still-pinned census record (same residual as
        # before), then require the new rebuild to match outside relocations.
        evidence = TRYFROMINT + 'census.json'
        current, _ = self.layer(start, evidence)
        index = {0x2a018e0: 342, 0x2a01f70: 344}[start]
        record = json.loads(self.pinned_bytes(WAVE2))['records'][index]
        self.assertEqual(record['id'], 'node115-i3929-hse2-%x' % current['start'])
        prior = {key: record[key] for key in
                 ('id', 'target', 'start', 'end', 'component', 'dependency', 'target_body_sha256')}
        prior['source'] = {
            'path': str(Path(WAVE2).with_name('bodies.bin')), 'encoding': 'binary',
            'offset': record['source_offset'], 'length': record['bytes'],
            'body_sha256': record['source_body_sha256'],
        }
        prior['relocations'] = {'path': WAVE2, 'pointer': ['records', index, 'relocations']}
        for key in ('target', 'start', 'end', 'component', 'dependency', 'target_body_sha256'):
            self.assertEqual(prior[key], current[key], key)
        self.assertEqual(current['id'], 'node115-ahtfd-%x' % current['start'])
        self.assertEqual(current['relocations']['path'], evidence)
        self.assertFalse(self.check_placement(prior, differences, raw_bytes=record['raw_equal_bytes']))
        self.check_placement(current)

    def test_later_links_keep_the_row_they_replaced(self):
        # The independent JSON path probe completes the second reference
        # in one peer result. Still replay both historical candidates.
        seen = set()
        for name, count in [('residual-splits', 42), ('residual-cleanup-splits', 36),
                            ('residual-entries', 48), ('residual-bulk', 36),
                            ('residual-navigation', 35), ('residual-sequences', 79),
                            ('residual-collect', 88), ('residual-sort', 181),
                            ('residual-builders', 93), ('residual-containers', 152),
                            ('residual-folds', 94)]:
            packet = PACKET.parent / ('RE-002-node115-hashbrown-' + name + '-link')
            records = json.loads((packet / 'linked-comparison.json').read_bytes())['records']
            self.assertEqual(len(records), count)
            for record in records:
                self.assertNotIn(record['id'], seen)
                seen.add(record['id'])
                self.assertTrue(record['id'].startswith(PREFIX))
                evidence = str((packet / 'linked-comparison.json').relative_to(ROOT))
                if record['id'] == 'node115-rsc-2486360':
                    # RE-012 stores only changed fields of the same import candidate.
                    evidence = 'research/work-items/RE-012-node115-peer-response-queue/append-link/offline.log'
                w, prior = self.layer(int(record['id'][len(PREFIX):], 16), evidence)
                self.assertEqual(w['id'], record['id'])
                for key in ('id', 'label', 'dependency', 'component'):
                    self.assertEqual(prior[key], w[key])
                self.assertEqual(w['source']['body_sha256'], record['sha256'])
                self.assertEqual(w['target_body_sha256'], record['sha256'])
                self.assertIsNone(w['relocations'])
                self.assertTrue(prior['relocations'])
        # The exact voter-map deque drop and the earlier partial import placement.
        w, prior = self.layer(0x458c2b0, 'research/work-items/RE-010-node115-i3917-step2-b/records.json')
        self.assertEqual(w['id'], 'node115-rsc-458c2b0')
        for key in ('id', 'dependency', 'component'):
            self.assertEqual(w[key], prior[key])
        self.assertIsNone(w['relocations'])
        self.assertTrue(self.check_placement(w))
        self.assertFalse(self.check_placement(prior, raw_bytes=242))
        # The queue iterator completed the intermediate gossip candidate.
        w, prior = self.layer(0x5135900, 'research/work-items/'
                              'RE-012-node115-peer-response-queue/tree-next-link/offline.log')
        self.assertEqual(w['id'], 'node115-gossip-dep-child-status-5135900')
        self.assertEqual(w['source']['body_sha256'], w['target_body_sha256'])
        self.assertIsNone(w['relocations'])
        self.assertEqual(prior['prior_candidate']['id'], 'node115-rsc-5135900')
        self.assertEqual(prior['source']['body_sha256'], prior['prior_candidate']['source']['body_sha256'])
        w, prior = self.layer(0x5c5f2a0, 'research/work-items/'
                              'RE-002-node115-json-error-path-link/linked-comparison.json')
        self.assertEqual(w['id'], 'node115-rsc-5c5f2a0')
        for key in ('id', 'label', 'dependency'):
            self.assertEqual(prior[key], w[key])
        self.assertEqual(w['source']['body_sha256'], w['target_body_sha256'])
        self.assertIsNone(w['relocations'])
        self.assertEqual(prior['evidence'], str((PEERS / 'comparison.json').relative_to(ROOT)))

    def test_windows_registered_and_qualified(self):
        records = self.census['records']
        self.assertEqual(sha(self.blob), self.census['bodies']['sha256'])
        self.assertEqual(len(self.blob), self.census['bodies']['bytes'])
        self.assertEqual(self.census['summary']['windows'], len(records))
        # Several source builds cover the same FDE, and later packets replace rows. Every census row
        # must be the oldest row of its registry history; how many rows lie above it is not a claim here.
        rows = {r['start']: self.history(r['start']) for r in records}
        self.assertEqual(sorted(rows), [r['start'] for r in records])
        self.assertEqual({a for a, w in self.live.items() if w['id'].startswith(PREFIX)} - rows.keys(), set())
        for layers in rows.values():
            for w in layers:
                if w.get('relocations') is None:
                    self.assertEqual(w['source']['body_sha256'], w['target_body_sha256'], w['id'])
        # Exactly five owners gained another placement after 731b97ed2c.
        # Check both stages before replaying their original census references.
        upgrades = {0x3d9e820: 133, 0x43cd5b0: 143, 0x44e56d0: 149, 0x59dbff0: 177,
                    0x5953240: 186}
        original = []
        for start, index in sorted(upgrades.items()):
            wave20 = start == 0x5953240
            packet = ('RE-002-i3929-wave20-sysroot-peer-relocations' if wave20
                      else 'RE-009-i3910-storage-relocations-wave4')
            proof = f'research/work-items/{packet}/comparison.json'
            w, prior = self.layer(start, proof)
            row = json.loads(self.pinned_bytes(proof))['records'][index]
            for key in ('id', 'start', 'end', 'target_body_sha256'):
                self.assertEqual(row[key], w[key])
                self.assertEqual(prior[key], w[key])
            self.assertEqual(row['source_body_sha256'], w['source']['body_sha256'])
            self.assertEqual(row['unlinked_sha256' if wave20 else 'prior_source_body_sha256'],
                             prior['source']['body_sha256'])
            self.assertEqual(w.get('relocations'), None if wave20 else
                             {'path': proof, 'pointer': ['records', index, 'relocations']})
            self.check_placement(w)
            self.check_placement(prior)
            original.append(prior)
        self.assertEqual(sha(json.dumps(original, sort_keys=True, separators=(',', ':')).encode()),
                         '80ccd3e21ccd665f2a7205dbf08c074c3a263806353e0f777d97230491494423')
        # Rows that another build put directly on a census row.
        shared = {a: layers[-2:] for a, layers in rows.items()
                  if len(layers) > 1 and 'id' in layers[-2]['prior_candidate']}
        same_id = {a for a, (active, prior) in shared.items() if active['id'] == prior['id']}
        for a in same_id:
            active, prior = shared[a]
            self.assertEqual(active['dependency'], prior['dependency'])
            self.assertNotEqual(active['source']['body_sha256'], prior['source']['body_sha256'])
        tokio = {0x5ce7d70, 0x5ce8660, 0x5cf3570, 0x5cf7b10, 0x5cf7cb0,
                 0x5cf8130, 0x5cf84c0, 0x5cf89c0, 0x5cf8bc0, 0x5cfc3e0}
        self.assertLessEqual(tokio, same_id)
        # RE-012 bound the last relocation fields in nine overlapping
        # transport bodies. The registry omits the mask for exact matches.
        transport = {0x475f000, 0x47803a0, 0x4780400, 0x4780840, 0x47808f0,
                     0x4783020, 0x4783080, 0x47831e0, 0x4783390}
        proof = 'research/work-items/RE-012-i3911-transport-bound-relocations/comparison.json'
        linked = {a for a, (active, _) in shared.items() if active.get('relocations') is None}
        self.assertEqual({a for a in linked if shared[a][0]['evidence'] == proof}, transport)
        self.assertLessEqual({0x5cdd0d0, 0x5cdd130, 0x5cdd190, 0x5cef8e0} | tokio | transport, linked)
        # Check the unlinked census against the archived original entries.
        # The placed bytes and all residual field lists are checked separately.
        # External bindings place a separate set of compiler sections.
        imports = PACKET.parent / 'RE-002-node115-sysroot-imports-link'
        for packet, count in ((PEERS, 1870), (imports, 1070)):
            name = str((packet / 'previous.json').relative_to(ROOT))
            archive = json.loads(self.pinned_bytes(name))
            self.assertEqual(len(archive), count)
            for i, prior in enumerate(archive):
                found = [w for w in rows[prior['start']] if w.get('prior_candidate') == {'path': name, 'pointer': [i]}]
                self.assertEqual(len(found), 1, (name, i))
                for key in ('id', 'label', 'component', 'dependency', 'target', 'start', 'end', 'target_body_sha256'):
                    self.assertEqual(found[0][key], prior[key])
        for i, r in enumerate(records):
            w = rows[r['start']][-1]
            self.assertEqual(w['id'], PREFIX + format(r['start'], 'x'))
            self.assertIn(r['dependency'], DEPENDENCIES)
            self.assertEqual((w['end'], w['dependency']), (r['end'], r['dependency']))
            self.assertEqual((w['source']['path'], w['source']['offset'], w['source']['body_sha256']),
                             (str(PACKET.relative_to(ROOT) / 'bodies.bin'), r['source_offset'], r['source_body_sha256']))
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
        proof = str((PEERS / 'comparison.json').relative_to(ROOT))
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
            if after > before:
                w, prior = self.layer(a, proof)
                self.assertEqual(w['id'], PREFIX + format(a, 'x'))
                self.assertEqual(prior, previous[registered])
                self.assertEqual(record['prior_index'], registered)
                self.assertEqual(previous[registered]['start'], a)
                self.assertEqual(w['source']['offset'], offset)
                self.assertEqual(w['source']['body_sha256'], sha(kept))
                self.assertEqual(w['source']['path'], str((PEERS / 'placed.bin').relative_to(ROOT)))
                self.assertEqual(w['relocations'], {'path': proof, 'pointer': ['records', index, 'relocations']}
                                 if residual else None)
                registered += 1
            else:
                self.assertIsNone(record['prior_index'])
                layers = self.history(a)
                self.assertNotIn(proof, [w['evidence'] for w in layers])
                self.assertEqual(layers[-1]['source']['body_sha256'], sha(raw))
            offset += n
        self.assertEqual((offset, rejected_offset), (len(source), len(rejected)))
        self.assertEqual((registered, exact, total_exact, fixed, gained), (1870, 880, 437858, 14008, 54516))

    def check_remove_kv_rematch(self, start, differences):
        # The registry retains the wave-3 ID. Each batch names the original
        # candidate in its replaces field and uses a separate census ID.
        batches = {
            0x26dfbe0: ('04', 123, 5, 240, 192),
            0x26dfcd0: ('05', 124, 145, 350, 310),
        }
        self.assertIn(start, batches)
        batch, prior_row, new_row, size, literal = batches[start]
        current, prior = self.layer(start, f'research/work-items/RE-002-node115-harness-rematch-{batch}/census.json')
        self.assertEqual(current['id'], f'node115-i3929-hse3-{start:x}')
        for key in ('id', 'target', 'start', 'end', 'component', 'dependency', 'target_body_sha256'):
            self.assertEqual(prior[key], current[key], key)
        records = []
        for window, packet, index in (
            (prior, 'RE-002-i3929-harness-same-extent-wave3', prior_row),
            (current, f'RE-002-node115-harness-rematch-{batch}', new_row),
        ):
            path = f'research/work-items/{packet}/census.json'
            self.assertEqual(window['evidence'], path)
            self.assertEqual(window['relocations'], {'path': path, 'pointer': ['records', index, 'relocations']})
            record = json.loads(self.pinned_bytes(path))['records'][index]
            for key in ('start', 'end', 'component', 'dependency', 'target_body_sha256'):
                self.assertEqual(record[key], window[key], key)
            self.assertEqual(window['source'], {
                'path': f'research/work-items/{packet}/bodies.bin', 'encoding': 'binary',
                'offset': record['source_offset'], 'length': size, 'body_sha256': record['source_body_sha256'],
            })
            records.append(record)
        old, new = records
        self.assertEqual(new['id'], f'node115-harness-rematch-{batch}-{start:x}')
        self.assertEqual(new['replaces'], old['id'])
        self.assertEqual((new['source_path'], new['source_encoding']),
                         (current['source']['path'], current['source']['encoding']))
        self.assertEqual(new['relocations'], old['relocations'])
        self.assertEqual((new['literal_bytes'], new['raw_equal_bytes']), (literal, literal))
        if start == 0x26dfcd0:
            # Batch 05 reproduces both the zeroed field and cleanup argument.
            self.assertEqual(self.read(0x26dfd85, 11), bytes.fromhex('48 c7 82 60 01 00 00 00 00 00 00'))
            self.assertEqual(self.read(0x26dfe16, 5), bytes.fromhex('48 8d 7c 24 30'))
        # Both raw comparisons fail. Only the earlier body has literal differences.
        self.assertFalse(self.check_placement(prior, differences))
        self.assertFalse(self.check_placement(current, raw_bytes=new['raw_equal_bytes']))

    def check_anyhow_rematch(self, start, differences):
        # The same registry ID now names the String object_drop_front body.
        # Only this slot changed here. The two nearby 141-byte candidates were
        # replaced separately by c97f30b8dd; see check_tryfromint_rematch.
        new_path = 'research/work-items/RE-002-node115-hashbrown-anyhow-message-drops/records.json'
        current, prior = self.layer(start, new_path)
        self.assertEqual(current['id'], 'node115-i3929-hse2-2a01ee0')
        for key in ('id', 'target', 'start', 'end', 'component', 'dependency', 'target_body_sha256'):
            self.assertEqual(prior[key], current[key], key)
        old_path = 'research/work-items/RE-002-i3929-harness-same-extent-wave2/census.json'
        old = json.loads(self.pinned_bytes(old_path))['records'][343]
        report = json.loads(self.pinned_bytes(new_path))
        new = report['records'][2]
        self.assertEqual(report['previous'], old)
        for w, path, index, record in ((prior, old_path, 343, old), (current, new_path, 2, new)):
            self.assertEqual(w['evidence'], path)
            self.assertEqual(w['relocations'], {'path': path, 'pointer': ['records', index, 'relocations']})
            for key in ('id', 'start', 'end', 'dependency', 'target_body_sha256'):
                self.assertEqual(w[key], record[key], key)
            self.assertEqual(w['source'], {
                'path': str(Path(path).with_name('bodies.bin')), 'encoding': 'binary',
                'offset': record['source_offset'], 'length': 141, 'body_sha256': record['source_body_sha256'],
            })
        self.assertEqual((new['receiver'], new['role']), ('String', 'object_drop_front'))
        table = report['tables'][0]
        self.assertEqual((table['receiver'], table['impl']), ('String', 0x6444bb8))
        self.assertEqual(table['methods'][new['role']]['compiler']['sha256'], new['source_body_sha256'])
        # Authenticate the selected method in the target's file-backed RELA table.
        rela = next(s for s in self.secs if s['name'] == '.rela.dyn')
        entries = struct.iter_unpack('<QQq', self.node[rela['offset']:rela['offset'] + rela['size']])
        self.assertEqual([(info, dest) for slot, info, dest in entries if slot == table['impl'] + 32],
                         [(8, current['start'])])  # R_X86_64_RELATIVE
        self.assertEqual(old['relocations'], [{k: v for k, v in r.items() if k != 'symbol'}
                                              for r in new['relocations']])
        self.assertEqual(report['baseline']['non_relocation_difference_offsets'], list(differences))
        self.assertFalse(self.check_placement(prior, differences, raw_bytes=107))
        self.assertFalse(self.check_placement(current, raw_bytes=109))
        # Both the normal and unwind paths release 80 bytes. The prior body
        # instead passes 72 on each path. Neither immediate is a RELA field.
        for w, size in ((prior, 72), (current, 80)):
            blob = self.pinned_bytes(w['source']['path'])
            for off in (64, 117):
                pos = w['source']['offset'] + off
                self.assertEqual(blob[pos:pos + 5], b'\xbe' + struct.pack('<I', size))

    def check_rebuild(self, start, differences):
        """A later packet rebuilt this unmatched candidate. Replay the original residual and the rebuilt body."""
        if start in (0x26dfbe0, 0x26dfcd0):
            self.check_remove_kv_rematch(start, differences)
        elif start == 0x2a01ee0:
            self.check_anyhow_rematch(start, differences)
        elif start in (0x2a018e0, 0x2a01f70):
            self.check_tryfromint_rematch(start, differences)
        else:
            # 1b61b12e4c (RE-002-node115-hashbrown-btree-remove-layouts) rebuilt these FDEs
            # under the same ID and kept the original candidate as prior_candidate.
            current, prior = self.layer(start, LAYOUTS)
            for key in ('id', 'target', 'start', 'end', 'component', 'dependency', 'target_body_sha256'):
                self.assertEqual(prior[key], current[key], key)
            self.assertTrue(prior['source']['path'].startswith(
                'research/work-items/RE-002-i3929-harness-same-extent-wave3/'))
            self.check_placement(prior, differences)
            self.check_placement(current)

    def test_residual_verdicts_agree_with_census_and_registry(self):
        first = json.loads((PACKET / 'review-verdicts.json').read_text())
        second = json.loads((PACKET / 'residual-verdicts.json').read_text())['fdes']
        matched = {r['start']: r for r in self.census['records']}
        covered = sorted((w['start'], w['end']) for w in self.registry['windows'] if w['target'] == 'node115')
        starts = [a for a, _ in covered]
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
                named = [w for w in self.history(int(va, 16)) if w['id'] == v['window']]
                self.assertTrue(named, va)
                self.assertEqual({w['dependency'] for w in named}, {v['dependency']}, va)
                self.assertIn(v['dependency'], DEPENDENCIES, va)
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
        # Retain the exact 124 identities checked in 731b97ed2c. Six old
        # upper twins lost their claim, and four of those VAs now have
        # independently rebuilt owners. Compare the live set separately.
        snapshot = (PACKET / 'owner-replay' / 'owners.tsv').read_bytes()
        self.assertEqual(sha(snapshot), '24b6334643a9fea906027da4b9ea03a7015e1ef2fa1d1bbb63aaf011437531d7')
        rows = list(csv.DictReader(snapshot.decode().splitlines(), delimiter='\t'))
        self.assertEqual(len(rows), len({int(r['start'], 16) for r in rows}))
        original = {r['start']: r['previous_id'] for r in rows if r['previous_id'] != '-'}
        current = {r['start']: r['active_id'] for r in rows if r['active_id'] != '-'}
        # Every FDE covered in the snapshot is still covered, whatever id holds it now. FDEs that
        # gained a window since then need a qualified body for the complete FDE, checked below.
        self.assertEqual(current.keys() - later.keys(), set())
        gained = later.keys() - current.keys()
        self.assertEqual(len(current.keys() - original.keys()), 216)
        self.assertEqual(original.keys() - current.keys(), {'0x4548960', '0x454c750'})
        self.assertEqual(len(current), 338)
        # Preserve all nine original same-extent comparisons. A later
        # build can reproduce a body outside the fields under the same ID.
        unmatched = {
            0x26dfaf0: (115, 116),
            0x26dfbe0: (8, 9, 27, 28, 50, 51, 98, 99, 115, 116, 124, 125, 142, 143, 161, 162),
            0x26dfcd0: (184, 185, 330),
            0x26e0340: (8, 9, 27, 28, 50, 51, 98, 99, 115, 116, 124, 125, 142, 143, 161, 162),
            0x26e06a0: (206, 207, 364),
            0x26e0f10: (9, 28, 51, 99, 115, 116, 125, 143, 162),
            0x2a018e0: (65, 118),
            0x2a01ee0: (65, 118),
            0x2a01f70: (65, 118),
        }
        self.assertTrue(unmatched.keys() <= {int(va, 16) for va in current})
        extents = {f['start']: f['end'] for f in eh_frame_records(self.node, self.secs)[1]}
        raw_equal = 0
        for r in rows:
            self.assertEqual(extents[int(r['start'], 16)], int(r['end'], 16))
            if r['active_id'] != '-':
                w = by_start[int(r['start'], 16)]
                self.assertEqual(w['end'], int(r['end'], 16))
                if w['start'] in unmatched:
                    self.check_rebuild(w['start'], unmatched[w['start']])
                # The live row, a rebuild or a later placement of it, matches outside relocations.
                raw_equal += self.check_placement(w)
        for va in gained:
            w = by_start[int(va, 16)]
            self.assertEqual(w['end'], extents[w['start']], va)
            if w.get('comparison_mode') == 'extent-mismatch':
                # An unmatched different-length candidate (e.g. RE-007-risk-spot-split) gets no
                # byte credit: authenticate both bodies, never their equivalence.
                self.assertEqual(sha(self.read(w['start'], w['end'] - w['start'])), w['target_body_sha256'], va)
                source = w['source']
                blob = self.pinned_bytes(source['path'])
                body = blob[source.get('offset', 0):source.get('offset', 0) + source['length']]
                self.assertEqual(sha(body), source['body_sha256'], va)
                self.assertNotEqual(len(body), w['end'] - w['start'], va)
                continue
            if w['start'] == 0x38dfb50 and w['evidence'] == 'research/work-items/RE-007-risk-builtin-tier-aligned/records.json':
                # 0d98c52448 (#3916) registered the built-in tier initializer as a partial
                # first-party comparison; reproduce the residual its packet records.
                self.assertEqual(w['evidence'], 'research/work-items/RE-007-risk-builtin-tier-aligned/records.json')
                self.assertEqual(w['relocations'], {'path': w['evidence'], 'pointer': ['relocations']})
                packet = json.loads(self.pinned_bytes(w['evidence']))
                size = w['end'] - w['start']
                source = w['source']
                body = self.pinned_bytes(source['path'])[source['offset']:source['offset'] + size]
                self.assertEqual((sha(body), packet['source_body_sha256']), (source['body_sha256'],) * 2)
                target = self.read(w['start'], size)
                self.assertEqual((sha(target), packet['target_body_sha256']), (w['target_body_sha256'],) * 2)
                result = byte_progress.compare(body, target, packet['relocations'])
                for key in ('bytes', 'raw_equal_bytes', 'equal_non_relocation_bytes', 'relocation_qualified',
                            'non_relocation_difference_offsets'):
                    self.assertEqual(result[key], packet['comparison'][key], key)
                self.assertFalse(result['relocation_qualified'])
                continue
            if (isinstance(w.get('relocations'), dict)
                    and w['relocations'].get('pointer', [None])[0] == 'records'
                    and len(w['relocations']['pointer']) == 3
                    and w['relocations']['pointer'][2] == 'relocations'):
                rec_path = w['relocations']['path']
                rec_idx = w['relocations']['pointer'][1]
                doc = json.loads(self.pinned_bytes(rec_path))
                rec = doc['records'][rec_idx]
                if 'differing_offsets' in rec:      # the liquidation group selectors of #3924 use shorter names
                    rec = {**rec, 'non_relocation_difference_offsets': rec['differing_offsets'],
                           'raw_equal_bytes': rec['raw_equal']}
                comp = rec.get('comparison') if isinstance(rec.get('comparison'), dict) else (
                    doc.get('comparison') if len(doc['records']) == 1 and isinstance(doc.get('comparison'), dict) else None
                )
                is_recorded_partial = bool(rec.get('non_relocation_difference_offsets')) or (
                    comp is not None and (
                        comp.get('equal_outside_relocations') is False
                        or comp.get('relocation_qualified') is False
                        or bool(comp.get('non_relocation_difference_offsets'))
                    )
                )
                if is_recorded_partial:
                    # Documented unmatched same-extent partial candidate (e.g. 0x51f8a10, 0x2e32e60):
                    # authenticate pinned source/target bodies and reproduce the exact recorded residual.
                    self.assertEqual((rec['start'], rec['end']), (w['start'], w['end']), va)
                    size = w['end'] - w['start']
                    source = w['source']
                    body = self.pinned_bytes(source['path'])[source.get('offset', 0):source.get('offset', 0) + size]
                    self.assertEqual((sha(body), rec['source_body_sha256']), (source['body_sha256'],) * 2)
                    target = self.read(w['start'], size)
                    self.assertEqual(sha(target), w['target_body_sha256'])
                    result = byte_progress.compare(body, target, rec['relocations'])
                    if 'raw_equal_bytes' in rec:
                        self.assertEqual(result['raw_equal_bytes'], rec['raw_equal_bytes'], va)
                    if 'non_relocation_difference_offsets' in rec:
                        self.assertEqual(result['non_relocation_difference_offsets'], rec['non_relocation_difference_offsets'], va)
                    if comp is not None:
                        if 'raw_equal_bytes' in comp:
                            self.assertEqual(result['raw_equal_bytes'], comp['raw_equal_bytes'], va)
                        if 'differing_bytes' in comp:
                            self.assertEqual(len(result['non_relocation_difference_offsets']), comp['differing_bytes'], va)
                        if 'non_relocation_difference_offsets' in comp:
                            self.assertEqual(result['non_relocation_difference_offsets'], comp['non_relocation_difference_offsets'], va)
                    self.assertTrue(result['non_relocation_difference_offsets'], va)
                    self.assertFalse(result['relocation_qualified'], va)
                    continue
            self.check_placement(w)
        # Later placements may fill in more operands, so the raw-equal count can only grow.
        self.assertGreaterEqual(raw_equal, 38)
        self.assertEqual(len(unmatched), 9)
        lost = {va for va in original if original[va] != current.get(va)}
        self.assertEqual(lost, {'0x4548960', '0x454c750', '0x4ca7b90', '0x4cc9db0',
                                '0x4ce89f0', '0x4d04680'})
        packet = PACKET.parent / 'RE-001-node115-upper-twins'
        audit = json.loads((packet / 'rule-h-audit.json').read_bytes())['packets'][packet.name]
        candidates = json.loads((packet / 'comparison.json').read_bytes())['records']
        retired = {hex(r['start']): r for r in candidates}
        for va in lost:
            self.assertIn(va, audit['retired_starts'])
            self.assertEqual(original[va], 'node115-upper-twin-' + va[2:])
            if va in current:
                self.assertEqual(current[va], 'node115-alt-l1map-library-' + va[2:])
            twin = retired[va]
            self.assertEqual(twin['start'] + twin['bytes'], extents[twin['start']])
            target = self.read(twin['start'], twin['bytes'])
            self.assertEqual(sha(target), twin['target_body_sha256'])
            offset = twin['source_offset']
            body = (packet / 'bodies.bin').read_bytes()[offset:offset + twin['bytes']]
            self.assertEqual(sha(body), twin['source_body_sha256'])
            result = byte_progress.compare(body, target, twin['relocations'])
            self.assertTrue(result['relocation_qualified'])
            self.assertEqual(result['raw_equal_bytes'], twin['raw_equal_bytes'])
            # Resolve the actual masked references on both sides. At least
            # one target must differ for every retired candidate.
            sites = []
            for field in twin['relocations']:
                off = field['offset']
                ends = []
                for start in (twin['sibling_start'], twin['start']):
                    disp, = struct.unpack('<i', self.read(start + off, 4))
                    ends.append(start + off + disp - field['addend'])
                sites.append([off, *ends])
            self.assertEqual(sites, twin['site_values'])
            self.assertTrue(any(a != b for _, a, b in sites), va)
        # Restore only the six withdrawn owners in the historical subset.
        later = {va: uid for va, uid in current.items() if va in original}
        later.update({va: 'node115-upper-twin-' + va[2:] for va in lost})
        self.assertEqual(later, original)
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
        for path in sorted((PACKET / 'harnesses').glob('*/HARNESS.json')):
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
