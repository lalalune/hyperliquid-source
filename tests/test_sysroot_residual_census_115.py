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
        cls.registry = json.loads((ROOT / 'research/byte-windows.json').read_text())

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

    def test_windows_registered_and_qualified(self):
        records = self.census['records']
        self.assertEqual(sha(self.blob), self.census['bodies']['sha256'])
        self.assertEqual(len(self.blob), self.census['bodies']['bytes'])
        self.assertEqual(self.census['summary']['windows'], len(records))
        rows = {w['start']: w for w in self.registry['windows'] if w['id'].startswith(PREFIX)}
        # Several source builds cover the same FDE. Check this packet's
        # candidate even where the registry counts a different build.
        shared = [w for w in self.registry['windows']
                  if w.get('prior_candidate', {}).get('id', '').startswith('node115-rsc-')]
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
        linked = [w for w in shared if w['relocations'] is None]
        self.assertEqual({w['start'] for w in linked}, {0x5cdd0d0, 0x5cdd130, 0x5cdd190, 0x5cef8e0} | same_id)
        for active in linked:
            self.assertEqual(active['source']['body_sha256'], active['target_body_sha256'])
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
                # without changing the original classification.
                start = int(va, 16)
                if is_covered(start):
                    w = by_start[start]
                    self.assertFalse(w['id'].startswith(PREFIX))
                    self.assertEqual(sha(self.read(start, w['end'] - start)), w['target_body_sha256'])
                    later[va] = w['id']
        self.assertEqual(len(later), 54)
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
