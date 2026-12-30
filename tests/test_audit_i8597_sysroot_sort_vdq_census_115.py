"""Verification and negative controls for RE-002-i3929-sysroot-sort-vdq-census (node #115)."""
import hashlib
import importlib.util
import json
from pathlib import Path
import struct
import sys
import tempfile
import unittest

def _load_sharded_registry(root_path, reg_path="research/byte-windows.json"):
    import sys as _sys
    from pathlib import Path as _Path
    _root = _Path(root_path).resolve()
    _tools = str(_root / "tools")
    if _tools not in _sys.path:
        _sys.path.insert(0, _tools)
    import byte_progress as _bp
    return _bp.load_registry(_root, reg_path)


ROOT = Path(__file__).resolve().parents[1]
REL = 'research/work-items/RE-002-i3929-sysroot-sort-vdq-census'
PACKET = ROOT / REL
TARGET_SHA256 = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
sys.path.insert(0, str(ROOT / 'tools'))
import byte_progress  # noqa: E402
import verify_packets  # noqa: E402


def _load_census():
    sys.dont_write_bytecode = True
    spec = importlib.util.spec_from_file_location('i3929_sysroot_sort_vdq_census', PACKET / 'census.py')
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


class SysrootSortVdqCensus115Tests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.mod = _load_census()
        cls.doc = json.loads((PACKET / 'census.json').read_text(encoding='utf-8'))
        cls.bodies = (PACKET / 'bodies.bin').read_bytes()
        cls.node = (ROOT / 'artifacts/node/115/hl-node').read_bytes()
        cls.text = next(s for s in cls.mod.sections(cls.node) if s['name'] == '.text')
        cls.shift = cls.text['offset'] - cls.text['address']

    def test_manifest_and_end_to_end_verification(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*").removeprefix("./") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-002-i3929-sysroot-sort-vdq-census/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip() and not line.strip().startswith("#")), ['README.md', 'bodies.bin', 'build.sh', 'census.json', 'census.py', 'harness/main.rs', 'harness/sort_extra.rs', 'harness/sort_key.rs', 'harness/sort_vdq.rs', 'offline.log'])
        self.assertEqual(_sha(self.node), TARGET_SHA256)
        self.assertEqual(self.doc['target']['sha256'], TARGET_SHA256)
        entries = verify_packets.parse_manifest(PACKET / 'MANIFEST.sha256')
        self.assertGreaterEqual(len(entries), 8)
        for expected, rel in entries:
            self.assertEqual(_sha((PACKET / rel).read_bytes()), expected, rel)

        n, total_b, raw_b = self.mod.verify(rebuild=False)
        s = self.doc['summary']
        self.assertGreaterEqual(n, 67)
        self.assertGreaterEqual(total_b, 55000)
        self.assertEqual((n, total_b, raw_b), (s['windows'], s['bytes'], s['raw_equal_bytes']))
        self.assertEqual(s['rejected_non_sysroot_locations'], 0)
        for w in self.doc['windows']:
            self.assertEqual(w['component'], 'foundation')
            self.assertIn(w['dependency'], {'rust-core', 'rust-alloc', 'rust-std'})
            self.assertTrue(w['id'].startswith(self.mod.WINDOW_PREFIX))

    def test_negative_and_corruption_controls(self):
        # 1. Harness and closure symbols must be rejected by classify_symbol
        self.assertIsNone(self.mod.classify_symbol('_ZN17hl_sysroot_b2_lib7run_all17h0000000000000000E'))
        self.assertIsNone(self.mod.classify_symbol('_ZN4core5slice4sort11{{closure}}17h0000000000000000E'))
        self.assertIsNone(self.mod.classify_symbol('_ZN4core3ptr13drop_in_place17h0000000000000000E'))

        # 2. Every window fails compare under a 1-bit flip in an unmasked byte
        for r in self.doc['records']:
            s, e = r['start'], r['end']
            n = e - s
            src = self.bodies[r['source_offset']:r['source_offset'] + n]
            tgt = self.node[s + self.shift:e + self.shift]
            masked = {
                i for rel in r['relocations']
                for i in range(rel['offset'], rel['offset'] + rel['width'])
            }
            unmasked_idx = next(i for i in range(n) if i not in masked)
            corrupted = bytearray(src)
            corrupted[unmasked_idx] ^= 1
            self.assertFalse(
                byte_progress.compare(bytes(corrupted), tgt, r['relocations'])['relocation_qualified'],
                f'unmasked bit flip survived at {s:#x}',
            )

        # 3. Truncated FDE extent is rejected
        r0 = self.doc['records'][0]
        src0 = self.bodies[r0['source_offset']:r0['source_offset'] + r0['bytes']]
        tgt0 = self.node[r0['start'] + self.shift:r0['end'] + self.shift]
        with self.assertRaises(ValueError):
            byte_progress.compare(src0[:-1], tgt0, r0['relocations'])

        # 4. Poisoned non-sysroot Location must be rejected by check_location_gate
        r_loc = next(r for r in self.doc['records'] if r['locations'])
        tgt_loc = self.node[r_loc['start'] + self.shift:r_loc['end'] + self.shift]
        poisoned_va = None
        for rel in r_loc['relocations']:
            if rel['kind'] in (2, 9, 41, 42):
                pos = rel['offset']
                disp = struct.unpack_from('<i', tgt_loc, pos)[0]
                poisoned_va = r_loc['start'] + pos + disp - rel['addend']
                break
        self.assertIsNotNone(poisoned_va)
        ok, _ = self.mod.check_location_gate(
            r_loc['start'], tgt_loc, r_loc['relocations'], {poisoned_va: 'l1/src/exchange.rs'}
        )
        self.assertFalse(ok)

    def test_staged_byte_progress_load_coverage(self):
        bw = _load_sharded_registry(ROOT)
        existing_ids = {w['id'] for w in bw['windows']}
        components = json.loads((ROOT / 'research/components.json').read_text(encoding='utf-8'))['components']
        if all(w['id'] in existing_ids for w in self.doc['windows']):
            cov = byte_progress.load_coverage(ROOT, 'research/byte-windows.json', components)
        else:
            new_spans = {(w['start'], w['end']) for w in self.doc['windows']}
            bw['windows'] = [
                w for w in bw['windows']
                if not w['id'].startswith(self.mod.WINDOW_PREFIX)
                and not any(w['start'] < ne and ns < w['end'] for ns, ne in new_spans)
            ]
            bw['windows'].extend(self.doc['windows'])
            bw['evidence_sha256'][f'{REL}/bodies.bin'] = _sha(self.bodies)
            bw['evidence_sha256'][f'{REL}/census.json'] = _sha((PACKET / 'census.json').read_bytes())
            with tempfile.NamedTemporaryFile(dir=ROOT / 'work', suffix='.json', mode='w', delete=False) as tmp:
                tmp_path = Path(tmp.name)
                json.dump(bw, tmp)
            try:
                cov = byte_progress.load_coverage(ROOT, tmp_path.relative_to(ROOT).as_posix(), components)
            finally:
                tmp_path.unlink(missing_ok=True)
        rows = [r for r in cov['windows'] if r['id'].startswith(self.mod.WINDOW_PREFIX)]
        self.assertEqual(len(rows), self.doc['summary']['windows'])
        self.assertEqual(sum(r['bytes'] for r in rows), self.doc['summary']['bytes'])
        self.assertEqual(sum(r['raw_equal_bytes'] for r in rows), self.doc['summary']['raw_equal_bytes'])
        self.assertTrue(all(r['relocation_qualified'] for r in rows))
        self.assertTrue(all(r.get('dependency') in {'rust-core', 'rust-alloc', 'rust-std'} for r in rows))


if __name__ == '__main__':
    unittest.main()
