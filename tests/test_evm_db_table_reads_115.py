"""RE-015 (issue 3909): node 115 EVM state Table::get readers, relocation-qualified rebuild."""
import hashlib
import importlib.util
import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-015-node115-evm-db-table-reads'
SPEC = importlib.util.spec_from_file_location('re015_evm_db_table_reads_verify', PACKET / 'verify.py')
verify = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(verify)
sys.path.insert(0, str(ROOT / 'tests'))
from replaced_rows import ReplacedRows  # noqa: E402

ROWS = [('0x3d48700', 301, 262, 'evm'), ('0x3d48830', 313, 274, 'evm'), ('0x3d48970', 370, 330, 'evm')]


class EvmDbTableReadsTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.rec = json.loads((PACKET / 'records.json').read_text())

    def test_manifest(self):
        self.assertEqual({line.split(None, 1)[1].strip().lstrip("*") for line in (PACKET / 'MANIFEST.sha256').read_text().splitlines() if line.strip()}, {'README.md', 'functions.json', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/rocks-sys/Cargo.toml', 'harness/rocks-sys/build.rs', 'harness/rocks-sys/src/lib.rs', 'harness/src/main.rs', 'offline.log', 'ours.bin', 'ours.json', 'records.json', 'verify.py'})
        for line in (PACKET / 'MANIFEST.sha256').read_text().splitlines():
            want, rel = line.split('  ', 1)
            self.assertEqual(hashlib.sha256((PACKET / rel).read_bytes()).hexdigest(), want, rel)

    def test_records_reproduce(self):
        self.assertEqual(verify.analyze(), self.rec)

    def test_relocation_qualified(self):
        got = [(f['start'], f['size'], f['raw_equal_bytes'], f['relocation_qualified']) for f in self.rec['functions']]
        self.assertEqual(got, [(a, n, r, True) for a, n, r, _ in ROWS])

    def test_only_callees_differ(self):
        allowed = {'function', 'GOT'}
        for f in self.rec['functions']:
            for o in f['operands']:
                if not o['equal']:
                    self.assertIn(o['kind'], allowed, (f['start'], o['field']))
                    to = o['node'] if o['kind'] == 'function' else o['node']['to']
                    self.assertEqual(to['kind'], 'function', (f['start'], o['field']))

    def test_corrupted_body_is_rejected(self):
        f = self.rec['functions'][0]
        ours = bytearray((PACKET / 'ours.bin').read_bytes())
        node = verify.Elf((ROOT / verify.NODE).read_bytes()).read(int(f['start'], 16), f['size'])
        ours[40] ^= 1
        self.assertFalse(verify.byte_progress.compare(bytes(ours[:f['size']]), node, f['relocations'])['relocation_qualified'])

    def test_registered_once(self):
        registry = verify.byte_progress.load_registry(ROOT)
        history = ReplacedRows(ROOT, registry)
        evidence = (PACKET / 'records.json').relative_to(ROOT).as_posix()
        for f, (_, _, _, owner) in zip(self.rec['functions'], ROWS):
            start, end = int(f['start'], 16), int(f['end'], 16)
            w, = [r for r in registry['windows'] if r['target'] == 'node115'
                  and r['start'] < end and r['end'] > start]
            self.assertEqual((w['start'], w['end'], w['component'], w['target_body_sha256']),
                             (start, end, owner, f['node_sha256']))
            # Replay every newer placement before checking the original compiler input.
            original = history.pinned(w, lambda row: row['evidence'] == evidence)
            self.assertEqual(original['source']['body_sha256'], f['ours_sha256'])
            self.assertEqual(history.record(original['relocations']), f['relocations'])


if __name__ == '__main__':
    unittest.main()
