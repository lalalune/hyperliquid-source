import hashlib
import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-001-i3917-bridge-abi-and-state-serialize'
sys.path.insert(0, str(ROOT / 'tools'))

from byte_progress import compare
from elf_index import sections
from verify_packets import parse_manifest, resolved


class TestBridgeI3917AbiAndStateSerialize115(unittest.TestCase):
    def test_manifest_sha256(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*").removeprefix("./") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-001-i3917-bridge-abi-and-state-serialize/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip() and not line.strip().startswith("#")), ['README.md', 'bodies.bin', 'harness_abi/Cargo.lock', 'harness_abi/Cargo.toml', 'harness_abi/src/main.rs', 'harness_state/Cargo.lock', 'harness_state/Cargo.toml', 'harness_state/src/main.rs', 'records.json', 'verify.py'])
        manifest = PACKET / 'MANIFEST.sha256'
        rows = parse_manifest(manifest)
        self.assertGreaterEqual(len(rows), 10)
        for expected_digest, rel in rows:
            target = resolved(ROOT, PACKET, rel)
            self.assertIsNotNone(target, f'Unresolved manifest row: {rel}')
            actual = hashlib.sha256(target.read_bytes()).hexdigest()
            self.assertEqual(actual, expected_digest, f'Digest mismatch for {rel}')

    def test_verify_script_self_test(self):
        proc = subprocess.run(
            [sys.executable, '-B', str(PACKET / 'verify.py'), '--self-test'],
            cwd=str(ROOT),
            capture_output=True,
            text=True,
            check=True,
        )
        out = json.loads(proc.stdout)
        self.assertEqual(out['verified_records'], 5)
        self.assertEqual(out['total_bytes'], 2468)
        self.assertEqual(out['first_party_bytes'], 814)
        self.assertEqual(out['vendored_bytes'], 1654)
        self.assertEqual(len(out['negative_controls']), 7)
        self.assertTrue(all(out['negative_controls'].values()))

    def test_records_exact_match_and_attribution(self):
        doc = json.loads((PACKET / 'records.json').read_text())
        bodies = (PACKET / 'bodies.bin').read_bytes()
        target_bytes = (ROOT / 'artifacts/node/115/hl-node').read_bytes()
        ttext = [s for s in sections(target_bytes) if s['name'] == '.text'][0]

        self.assertEqual(len(doc['records']), 5)
        by_id = {r['id']: r for r in doc['records']}
        self.assertIsNone(by_id['node115-i3917-bridge-state-ser-44d27a0']['dependency'])
        for vid in (
            'node115-i3917-bridge-abi-tags123-44e6980',
            'node115-i3917-bridge-abi-tag7-44e6c40',
            'node115-i3917-bridge-abi-tag0-44e82d0',
            'node115-i3917-bridge-abi-tag5-44e96a0',
        ):
            self.assertEqual(by_id[vid]['dependency'], 'vendored-crates')

        for rec in doc['records']:
            s, sz = rec['start'], rec['size']
            toff = ttext['offset'] + s - ttext['address']
            tbody = target_bytes[toff:toff + sz]
            sbody = bodies[rec['source_offset']:rec['source_offset'] + sz]
            res = compare(sbody, tbody, rec['relocations'])
            self.assertTrue(res['relocation_qualified'], rec['id'])
            self.assertEqual(res['non_relocation_difference_offsets'], [], rec['id'])

    def test_forbid_unsafe_in_harnesses(self):
        for rel in ('harness_state/src/main.rs', 'harness_abi/src/main.rs'):
            text = (PACKET / rel).read_text()
            self.assertIn('#![forbid(unsafe_code)]', text)


if __name__ == '__main__':
    unittest.main()
