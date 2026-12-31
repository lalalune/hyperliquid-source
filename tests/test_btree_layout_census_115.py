"""Checks for RE-002-node115-btree-layout-census that need no local Rust toolchain."""
import hashlib
import json
import struct
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-002-node115-btree-layout-census'
sys.path[:0] = [str(ROOT / 'tools'), str(ROOT / 'tests')]
import byte_progress  # noqa: E402
from packet_files import previous as step_back  # noqa: E402
from elf_index import sections  # noqa: E402
from replaced_rows import DEPENDENCY_WAVES, unfilled  # noqa: E402

NODE = ROOT / 'artifacts/node/115/hl-node'
RUSTC = b'/rustc/59807616e1fa2540724bfbac14d7976d7e4a3860/library/'
JEMALLOC = {'_rjem_malloc', '_rjem_realloc', '_rjem_sdallocx'}


def sha(data):
    return hashlib.sha256(data).hexdigest()


class BTreeLayoutCensus115Tests(unittest.TestCase):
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

    def test_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*").removeprefix("./") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-002-node115-btree-layout-census/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip() and not line.strip().startswith("#")), ['README.md', 'bodies.bin', 'census.json', 'census.py', 'gen_harness.py', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/bin_btl/Cargo.toml', 'harness/bin_btl/src/main.rs', 'harness/lib_btl/Cargo.toml', 'harness/lib_btl/src/lib.rs', 'layouts.json', 'lib_template.rs', 'residual.json', 'residual.py', 'sibling-claims.json'])
        rows = [l.split('  ', 1) for l in (PACKET / 'MANIFEST.sha256').read_text().splitlines() if l.strip()]
        names = {r for _, r in rows}
        for required in ('README.md', 'census.py', 'census.json', 'bodies.bin', 'residual.py', 'residual.json',
                         'gen_harness.py', 'lib_template.rs', 'layouts.json', 'sibling-claims.json',
                         'harness/Cargo.toml', 'harness/Cargo.lock', 'harness/lib_btl/src/lib.rs'):
            self.assertIn(required, names)
        for digest, rel in rows:
            self.assertEqual(sha((PACKET / rel).read_bytes()), digest, rel)

    def test_generated_harness_is_current(self):
        template = (PACKET / 'lib_template.rs').read_text()
        lib = (PACKET / 'harness/lib_btl/src/lib.rs').read_text()
        head, tail = template.split('// CALLS')
        self.assertTrue(lib.startswith(head) and lib.endswith(tail))

    def test_windows_registered_and_qualified(self):
        self.assertEqual(sha(self.node), self.census['target']['sha256'])
        records = self.census['records']
        self.assertEqual(sha(self.blob), self.census['bodies']['sha256'])
        self.assertEqual(self.census['summary']['windows'], len(records))
        # The dependency and foundation relocation waves place references on rows that are checked below. Step back over them.
        registered = []
        for w in self.registry['windows']:
            w = unfilled(w, DEPENDENCY_WAVES)
            # The archive shrink_to now has a fully linked Storage build.
            # Verify it against #115, then keep checking all seven wave 4 fields.
            if w['id'] == 'node115-rust-alloc-storage-archive-24d2dd0':
                self.assertEqual(w['evidence'], 'research/work-items/RE-009-i3910-other-drops/comparison.json')
                self.assertIsNone(w['relocations'])
                self.assertEqual(w['source']['body_sha256'], w['target_body_sha256'])
                w = step_back(w)
            while '-foundation-relocations-wave' in w['evidence'] and 'evidence' in w.get('prior_candidate', {}):
                w = step_back(w)
            registered.append(w)
        rows = {w['start']: w for w in registered if w['id'].startswith('node115-btl-')}
        # Reconstruct the seven layout candidates preceding the split placements.
        splits = [w for w in rows.values()
                  if w['evidence'].endswith('node115-hashbrown-collection-splits-link/linked-comparison.json')]
        self.assertEqual(len(splits), 7)
        for w in splits:
            prior = w['prior_candidate']
            for key in ('id', 'start', 'end', 'target_body_sha256', 'dependency', 'label'):
                self.assertEqual(w[key], prior[key])
            self.assertEqual(w['target_body_sha256'], w['source']['body_sha256'])
            self.assertIsNone(w['relocations'])
            self.assertTrue(prior['relocations'])
            rows[w['start']] = prior
        # Check the input census mask separately from the residual mask.
        path = 'research/work-items/RE-002-node115-collections-peer-relocations/previous.json'
        previous = json.loads((ROOT / path).read_bytes())
        placed = [w for w in rows.values() if w.get('prior_candidate', {}).get('path') == path]
        self.assertEqual(len(placed), 130)
        for w in placed:
            index, = w['prior_candidate']['pointer']
            prior = previous[index]
            for key in ('id', 'start', 'end', 'target_body_sha256', 'dependency'):
                self.assertEqual(prior[key], w[key])
            rows[w['start']] = prior
        # Several source builds cover the same FDE. Check this packet's
        # candidate even where the registry counts a different build.
        shared = []
        peer_count = 0
        storage_starts = []
        for active in registered:
            if active['id'].startswith('node115-btl-'):
                continue
            prior = active.get('prior_candidate', {})
            if prior.get('prior_candidate', {}).get('id', '').startswith('node115-btl-'):
                # Storage wave 4 placed seven relocations on the archive VecDeque::shrink_to build.
                if active['id'] == 'node115-rust-alloc-storage-archive-24d2dd0':
                    self.assertEqual(active['evidence'],
                                     'research/work-items/RE-009-i3910-storage-relocations-wave4/comparison.json')
                    self.assertEqual(prior['evidence'],
                                     'research/work-items/RE-009-node115-archive-admission/records.json')
                    self.assertEqual(prior['source']['body_sha256'],
                                     prior['prior_candidate']['source']['body_sha256'])
                    storage_starts.append(active['start'])
                else:
                    self.assertEqual(active['evidence'],
                                     'research/work-items/RE-002-i3929-sysroot-peer-relocations/comparison.json')
                    peer_count += 1
                for field in ('id', 'start', 'end', 'target_body_sha256', 'target', 'dependency'):
                    self.assertEqual(active[field], prior[field])
                active = prior
                prior = active['prior_candidate']
            if prior.get('id', '').startswith('node115-btl-'):
                shared.append(active)
        self.assertEqual(storage_starts, [0x24d2dd0])
        self.assertEqual(peer_count, 22)
        self.assertEqual(len(shared), 36)
        for active in shared:
            prior = active['prior_candidate']
            self.assertNotIn(active['start'], rows)
            for field in ('start', 'end', 'target_body_sha256'):
                self.assertEqual(active[field], prior[field])
            rows[active['start']] = prior
        self.assertEqual(sorted(rows), [r['start'] for r in records])
        for i, r in enumerate(records):
            w = rows[r['start']]
            self.assertEqual(w['target_body_sha256'], r['target_body_sha256'])
            self.assertEqual(w['source']['body_sha256'], r['source_body_sha256'])
            self.assertEqual((w['end'], w['dependency']), (r['end'], 'rust-alloc'))
            self.assertIn(r['family'], ('alloc::collections::btree', 'alloc::collections::vec_deque'))
            self.assertEqual(w['relocations'], {'path': str(PACKET.relative_to(ROOT) / 'census.json'),
                                                'pointer': ['records', i, 'relocations']})
            body = self.blob[r['source_offset']:r['source_offset'] + r['end'] - r['start']]
            self.assertEqual(sha(body), r['source_body_sha256'])
            target = self.read(r['start'], r['end'] - r['start'])
            self.assertEqual(sha(target), r['target_body_sha256'])
            cmp = byte_progress.compare(body, target, r['relocations'])
            self.assertTrue(cmp['relocation_qualified'], hex(r['start']))
            self.assertFalse(any('MISMATCH' in k for k in r['link_outcomes']), hex(r['start']))
            self.assertNotIn('code-callee-differs', r['link_outcomes'], hex(r['start']))
            positive = sum(r['link_outcomes'].get(k, 0) for k in ('code-equal', 'data-equal', 'external-unresolved'))
            self.assertEqual(r['positive_references'], positive)
            self.assertGreater(positive, 0, hex(r['start']))

    def test_windows_do_not_overlap(self):
        spans = sorted((w['start'], w['end'], w['id']) for w in self.registry['windows'] if w['target'] == 'node115')
        for (a, b, x), (c, d, y) in zip(spans, spans[1:]):
            if x.startswith('node115-btl-') or y.startswith('node115-btl-'):
                self.assertLessEqual(b, c, (x, y))

    def test_referenced_locations_are_rustc_library(self):
        """Every panic Location a matched #115 function takes the address of is a rustc 1.95.0 library path."""
        rela = next(s for s in self.secs if s['name'] == '.rela.dyn')
        relative = {}
        for p in range(rela['offset'], rela['offset'] + rela['size'], 24):
            off, info, add = struct.unpack_from('<QQq', self.node, p)
            if info & 0xffffffff == 8:
                relative[off] = add
        checked = 0
        for r in self.census['records']:
            body = self.read(r['start'], r['end'] - r['start'])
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
                    self.assertTrue(path.startswith(RUSTC), (hex(r['start']), path))
                    checked += 1
        self.assertGreater(checked, 100)

    def test_external_symbols_are_registered_jemalloc(self):
        labels = {w['start']: w['label'].split()[-1] for w in self.registry['windows'] if w['target'] == 'node115'}
        ext = self.census['summary']['external_symbols']
        self.assertEqual(set(ext), JEMALLOC)
        for name, addr in ext.items():
            self.assertEqual(labels[int(addr, 16)], name)

    def test_residual_classes_cover_scan(self):
        res = json.loads((PACKET / 'residual.json').read_text())
        self.assertEqual(sum(c['fdes'] for c in res['classes'].values()), res['uncovered_library_location_fdes'])
        self.assertEqual(sum(c['bytes'] for c in res['classes'].values()), res['uncovered_library_location_bytes'])
        generic = res['classes']['sysroot-generic']
        self.assertEqual(sum(g['fdes'] for g in res['sysroot_generic_groups']), generic['fdes'])


if __name__ == '__main__':
    unittest.main()
