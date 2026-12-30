"""Checks for RE-002-node115-rust-sysroot-identity that need no local Rust toolchain."""
import hashlib
import json
import re
import struct
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-002-node115-rust-sysroot-identity'
CENSUS = ROOT / 'research/work-items/RE-002-node115-std-census'
sys.path.insert(0, str(ROOT / 'tools'))
import byte_progress  # noqa: E402
from elf_index import sections  # noqa: E402
from packet_files import as_registered  # noqa: E402

NODE = ROOT / 'artifacts/node/115/hl-node'
COMMIT = '59807616e1fa2540724bfbac14d7976d7e4a3860'


def sha(data):
    return hashlib.sha256(data).hexdigest()


class RustSysrootIdentity115Tests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.node = NODE.read_bytes()
        cls.secs = sections(cls.node)
        cls.identity = json.loads((PACKET / 'identity.json').read_text())
        cls.registry = byte_progress.load_registry(ROOT)
        cls.by_id = {w['id']: w for w in as_registered(cls.registry['windows'], PACKET.name)}
        cls.census = json.loads((CENSUS / 'census.json').read_text())

    def read(self, va, n):
        for s in self.secs:
            if s['flags'] & 2 and s['type'] != 8 and s['address'] <= va and va + n <= s['address'] + s['size']:
                off = s['offset'] + va - s['address']
                return self.node[off:off + n]
        raise AssertionError(f'unmapped {va:#x}')

    def test_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*").removeprefix("./") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-002-node115-rust-sysroot-identity/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip() and not line.strip().startswith("#")), ['README.md', 'bodies.bin', 'identity.json', 'rust-COPYRIGHT', 'rust-LICENSE-MIT', 'verify.py'])
        rows = [l.split('  ', 1) for l in (PACKET / 'MANIFEST.sha256').read_text().splitlines() if l.strip()]
        self.assertEqual({r for _, r in rows},
                         {'README.md', 'verify.py', 'identity.json', 'bodies.bin', 'rust-COPYRIGHT', 'rust-LICENSE-MIT'})
        for digest, rel in rows:
            self.assertEqual(sha((PACKET / rel).read_bytes()), digest, rel)

    def test_node_names_exact_rustc_and_lld(self):
        self.assertEqual(sha(self.node), self.identity['target']['sha256'])
        comment = next(s for s in self.secs if s['name'] == '.comment')
        strings = [x.decode() for x in self.node[comment['offset']:comment['offset'] + comment['size']].split(b'\0') if x]
        self.assertEqual(strings, self.identity['toolchain']['comment'])
        self.assertIn('rustc version 1.95.0 (59807616e 2026-04-14)', strings)
        commits = set(re.findall(rb'/rustc/([0-9a-f]{40})/', self.node))
        self.assertEqual(commits, {COMMIT.encode()})
        self.assertEqual(self.identity['toolchain']['rustc_path_commits'], {COMMIT: 110})
        self.assertNotIn(b'rustlib/src/rust/library', self.node)
        # std's vendored crates: #115's versions are the 1.95.0 sysroot's, and 1.94.1's cannot supply them.
        deps = sorted({m.decode() for m in re.findall(rb'/rust/deps/([a-z0-9_-]+?-[0-9]+\.[0-9]+\.[0-9]+)/', self.node)})
        self.assertEqual(deps, ['addr2line-0.25.1', 'gimli-0.32.3', 'hashbrown-0.16.1', 'miniz_oxide-0.8.9',
                                'rustc-demangle-0.1.27'])
        vendored = self.identity['toolchain']['std_vendored_crates']
        self.assertEqual(vendored['node'], deps)
        self.assertTrue(set(deps) <= set(vendored['sysroot']))
        control = self.identity['control_rustc_1_94_1']['std_vendored_crates']
        self.assertNotIn('rustc-demangle-0.1.27', control['sysroot'])
        self.assertFalse(control['node_subset_of_sysroot'])
        inputs = {r['file']: r['sha256'] for r in self.identity['sysroot_inputs']}
        for row in self.census['inputs']:
            self.assertEqual(inputs[row['file']], row['sha256'], row['file'])

    def test_new_windows_registered_and_qualified(self):
        records = self.identity['records']
        blob = (PACKET / 'bodies.bin').read_bytes()
        self.assertEqual(sha(blob), self.identity['bodies']['sha256'])
        rows = {w['start']: w for w in as_registered(self.registry['windows'], PACKET.name)
                if w['id'].startswith('node115-sysid-')}
        # Several source builds cover the same FDE. Check this packet's
        # candidate even where the registry counts a different build.
        def sysid_prior(w):
            # A later relocation fill keeps the row it replaced, so the build of this packet can sit deeper in the chain.
            p = w.get('prior_candidate')
            while isinstance(p, dict):
                if p.get('id', '').startswith('node115-sysid-'):
                    return {**{k: v for k, v in w.items() if k != 'prior_candidate'}, **p}
                p = p.get('prior_candidate')
            return None
        shared = [w for w in self.registry['windows'] if sysid_prior(w) and not w['id'].startswith('node115-sysid-')]
        self.assertTrue(shared)
        for active in shared:
            prior = sysid_prior(active)
            self.assertNotIn(active['start'], rows)
            for field in ('start', 'end', 'target_body_sha256'):
                self.assertEqual(active[field], prior[field])
            rows[active['start']] = prior
        rows = sorted(rows.values(), key=lambda w: w['start'])
        self.assertEqual([(w['start'], w['end']) for w in rows], [(r['start'], r['end']) for r in records])
        for i, (w, r) in enumerate(zip(rows, records)):
            self.assertEqual(w['dependency'], r['dependency'])
            self.assertEqual(w['relocations']['pointer'], ['records', i, 'relocations'])
            body = blob[r['source_offset']:r['source_offset'] + r['end'] - r['start']]
            target = self.read(r['start'], r['end'] - r['start'])
            self.assertEqual(sha(target), w['target_body_sha256'])
            cmp = byte_progress.compare(body, target, r['relocations'])
            self.assertTrue(cmp['relocation_qualified'], hex(r['start']))
        self.assertNotIn(0x5c74d60, {r['start'] for r in records})

    def test_corrections_applied(self):
        legacy = self.by_id['node115-libcore-parent']
        # The rustc 1.94.1 artifact body is gone: a rustc 1.95.0 body backs the window (this packet's repoint,
        # or RE-002-node115-std-float-link's linked code, which supersedes it).
        self.assertIn(legacy['source']['path'], ('research/work-items/RE-002-node115-std-census/bodies.bin',
                                                 'research/work-items/RE-002-node115-std-float-link/linked-code.bin'))
        self.assertTrue(self.identity['rustc_1_94_1_debugstruct_window']['bodies_identical'])
        self.assertNotIn('node115-std-5aabaf0', self.by_id)
        self.assertEqual(self.by_id['node115-std-5c9d1a0']['dependency'], 'rust-std')
        self.assertIn('lazy_lock14panic_poisoned', self.by_id['node115-std-5c9d1a0']['label'])
        self.assertIn('async_fn_resumed_panic', self.by_id['node115-std-1681e80']['label'])
        self.assertIn('neg', self.by_id['node115-std-1681de0']['label'])
        self.assertNotIn('UpperHex', self.by_id['node115-std-168a430']['label'])

    def census_data_target(self, start):
        """Node address reached by the first PC32 field of a census window (lea of its message)."""
        record = next(r for r in self.census['records'] if r['start'] == start)
        row = next(x for x in record['relocations'] if x['kind'] == 2)
        field = struct.unpack('<i', self.read(start + row['offset'], 4))[0]
        return start + row['offset'] + field - row['addend']

    def test_negative_controls_from_node_bytes(self):
        # The census labelled this window overflow_panic::div; #115 loads the negate message.
        self.assertEqual(self.read(self.census_data_target(0x1681de0), 31), b'attempt to negate with overflow')
        # Removed window: the switch table it indexes names Hyperliquid errors, not ParseIntError kinds.
        table = 0x93c6a0
        offs = struct.unpack('<3i', self.read(table, 12))
        lens = struct.unpack('<3Q', self.read(0x93c688, 24))
        names = [self.read(table + o, n) for o, n in zip(offs, lens)]
        self.assertEqual(names, [b'max peers reached', b'not validator or sentry', b'abci state request rate limited'])


if __name__ == '__main__':
    unittest.main()
