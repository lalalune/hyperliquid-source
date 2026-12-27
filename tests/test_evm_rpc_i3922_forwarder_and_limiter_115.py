"""Offline #115 evidence for the expensive-call mutex and three response codecs."""
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-011-i3922-rpc-forwarder-and-limiter'
SHARD = ROOT / 'research/byte-windows/evm-rpc-forwarder-and-limiter.json'
DIGEST = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'


class ForwarderLimiter115(unittest.TestCase):
    def test_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-011-i3922-rpc-forwarder-and-limiter/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'build-codecs.sh', 'build-limiter.sh', 'codecs.json', 'codecs.log', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/src/main.rs', 'limiter.json', 'limiter.log', 'limiter_profile.rs', 'objects.bin', 'offline.log', 'records.json', 'verify.py'])
        rows = (PACKET / 'MANIFEST.sha256').read_text().splitlines()
        self.assertGreaterEqual(len(rows), 13)
        for row in rows:
            digest, name = row.split('  ', 1)
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)

    def test_fdes_placements_and_corruption_controls(self):
        run = subprocess.run([sys.executable, '-B', str(PACKET / 'verify.py'), '--self-test'],
                             cwd=ROOT, text=True, capture_output=True, check=False)
        self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
        self.assertIn('rejected 26 corruptions across four FDEs', run.stdout)
        self.assertIn('PASS node115 ' + DIGEST, run.stdout)

    def test_unplaced_functions_and_callers(self):
        specs = [(0x16eeaa0, 941, 30, 12, 0x175d1a1, None),
                 (0x1700bd0, 445, 9, 5, 0x174ab57, 'serde_json'),
                 (0x17023b0, 295, 8, 4, 0x174af02, 'jsonrpsee-types'),
                 (0x173ea10, 269, 8, 3, 0x17023e6, 'serde_json')]
        shard = json.loads(SHARD.read_bytes())['windows']
        records = json.loads((PACKET / 'records.json').read_bytes())
        self.assertEqual(records['target_sha256'], DIGEST)
        blob = (PACKET / 'objects.bin').read_bytes()
        self.assertEqual(len(blob), 1950)
        self.assertEqual([w['start'] for w in shard], [spec[0] for spec in specs[1:-1]])
        by_start = {w['start']: w for w in shard}
        for spec, r in zip(specs, records['records'], strict=True):
            va, size, fields, sites, call, dep = spec
            with self.subTest(start=hex(va)):
                if va not in (0x16eeaa0, 0x173ea10):
                    w = by_start[va]
                    self.assertEqual(w['end'], va + size)
                    self.assertEqual(w.get('dependency_identity'), 'vendored-crates:' + dep if dep else None)
                    self.assertEqual(w['source']['offset'], r['source_offset'])
                    self.assertEqual(w['source']['body_sha256'], r['source_body_sha256'])
                self.assertEqual((r['start'], r['end']), (va, va + size))
                self.assertEqual(r['caller']['call'], call)
                self.assertEqual(len(r['target_fde']['sites']['call_sites']), sites)
                self.assertEqual(len(r['relocations']), fields)
                self.assertEqual(len(r['bindings']), fields)
                self.assertEqual(r['comparison']['equal_non_relocation_bytes'], size - 4*fields)
                self.assertFalse(r['comparison']['raw_equal'])
                off = r['source_offset']
                body = blob[off:off + size]
                self.assertEqual(hashlib.sha256(body).hexdigest(), r['source_body_sha256'])
                for reloc in r['relocations']:
                    pos = reloc['offset']
                    self.assertEqual(body[pos:pos+4], bytes(4))

    def test_rebuild_controls_and_nonmatching_helpers(self):
        for probe, neg in [('codecs', 440), ('limiter', 868)]:
            capture = json.loads((PACKET / (probe + '.json')).read_bytes())
            log = (PACKET / (probe + '.log')).read_text()
            self.assertEqual(capture['control']['size'], neg)
            self.assertIn('two identical captures ' + capture['link_sha256'], log)
            self.assertIn('PASS node115 ' + DIGEST, log)
        profile, parse, owned, raw = json.loads((PACKET / 'records.json').read_bytes())['records']
        self.assertEqual(profile['caller']['path'], 'evm_rpc/src/expensive_call_limiter.rs')
        self.assertEqual(profile['caller']['line'], 53)
        self.assertEqual([b['source_size'] for b in profile['bindings'] if b['target'] == 0x16e7320],
                         [162, 162])
        self.assertEqual(parse['bindings'][0]['source_size'], 1912)
        self.assertEqual(raw['bindings'][1]['source_size'], 2137)
        self.assertEqual(owned['bindings'][0]['target'], raw['start'])
        self.assertEqual(owned['bindings'][3]['target_data'], [122, 177, 163, 170])
        self.assertEqual(parse['bindings'][4]['target'], owned['bindings'][2]['target'])
        self.assertNotEqual(parse['bindings'][4]['source'], owned['bindings'][2]['source'])


if __name__ == '__main__':
    unittest.main()
