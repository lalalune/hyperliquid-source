"""Targeted tests for RE-011-i3922-store-block-tx-count (Refs 3922). MIT."""
import hashlib
import json
import subprocess
import sys
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
PACKET_DIR = REPO_ROOT / 'research' / 'work-items' / 'RE-011-i3922-store-block-tx-count'
START, END = 0x2A0C2D0, 0x2A0C919

sys.path.insert(0, str(REPO_ROOT / 'tools'))
from verify_packets import parse_manifest  # noqa: E402


class TestEvmRpcI3922StoreBlockTxCount115(unittest.TestCase):
    def test_manifest_hashes(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-011-i3922-store-block-tx-count/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'bodies.bin', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/mybin/Cargo.toml', 'harness/mybin/src/main.rs', 'harness/mylib/Cargo.toml', 'harness/mylib/src/lib.rs', 'offline.log', 'records.json', 'variants.py', 'verify.py'])
        entries = parse_manifest(PACKET_DIR / 'MANIFEST.sha256')
        self.assertEqual(len(entries), 12)
        for want, rel in entries:
            self.assertEqual(hashlib.sha256((PACKET_DIR / rel).read_bytes()).hexdigest(), want, rel)

    def test_self_test(self):
        res = subprocess.run([sys.executable, str(PACKET_DIR / 'verify.py'), '--self-test'],
                             capture_output=True, text=True, check=False)
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        self.assertIn('window 0x2a0c2d0..0x2a0c919 1609 B raw_equal 1465 relocations 36 non_relocation_diffs 0', res.stdout)
        self.assertIn('36 fields, 18 candidate symbols, 18 #115 destinations, one-to-one', res.stdout)
        self.assertIn('Location 0x6445028: evm_rpc/src/evm_store.rs:225:31', res.stdout)
        self.assertIn('PASS (SELF-TEST): 1/1 window relocation-qualified, 1609 B', res.stdout)

    def test_registry_entry(self):
        shard = json.loads((REPO_ROOT / 'research' / 'byte-windows' / 'fp-evm-rpc.json').read_text(encoding='utf-8'))
        rec = json.loads((PACKET_DIR / 'records.json').read_text(encoding='utf-8'))['records'][0]
        hits = [w for w in shard['windows'] if w['start'] == START]
        self.assertEqual(len(hits), 1)
        self.assertEqual(hits[0]['end'], END)
        self.assertEqual(hits[0]['component'], 'evm-rpc')
        self.assertNotIn('dependency', hits[0])
        w = hits[0]
        if w.get('relocations') is None:
            self.assertEqual(w['source']['body_sha256'], w['target_body_sha256'])
            w = w['prior_candidate']
        self.assertEqual(w['relocations']['pointer'], ['records', 0, 'relocations'])
        self.assertEqual(w['source']['body_sha256'], rec['source_body_sha256'])

    def test_offline_log_records_rebuild_and_variants(self):
        log = (PACKET_DIR / 'offline.log').read_text(encoding='utf-8')
        self.assertIn('PASS (REBUILD): body 1609 B and 36 relocation symbols equal the committed candidate', log)
        self.assertIn('variant final                      1609 B raw_equal 1465 non_relocation_diffs 0 qualified True', log)
        self.assertIn('variant let_else_into_header       1612 B != 1609 B', log)
        self.assertIn('variant bytes_1_12_2               1609 B raw_equal 1458 non_relocation_diffs 7 qualified False', log)
        self.assertIn('variant flat_tail_types            1385 B != 1609 B', log)


if __name__ == '__main__':
    unittest.main()
