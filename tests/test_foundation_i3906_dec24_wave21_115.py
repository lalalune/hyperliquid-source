import json
from pathlib import Path
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-001-i3906-foundation-dec24-wave21'
SHARD = ROOT / 'research/byte-windows/fp-foundation-3906-dec24-wave21.json'


@unittest.skipUnless((ROOT / 'artifacts/node/115/hl-node').exists(), 'node #115 is not available')
class Wave21(unittest.TestCase):
    def test_bodies_match_and_corruption_is_rejected(self):
        run = subprocess.run([sys.executable, '-B', PACKET / 'verify.py', '--self-test'], capture_output=True, text=True)
        self.assertEqual(run.returncode, 0, run.stderr)
        self.assertEqual(run.stdout.count(' 0 differences outside '), 1)
        self.assertGreaterEqual(run.stdout.count('rejected: '), 6)

    def test_the_text_table_check_rejects_another_table(self):
        sys.path.insert(0, str(PACKET))
        try:
            import importlib.util
            spec = importlib.util.spec_from_file_location('wave21_verify', PACKET / 'verify.py')
            verify = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(verify)
        finally:
            sys.path.pop(0)
        target = verify.Target((ROOT / 'artifacts/node/115/hl-node').read_bytes())
        record = json.loads((PACKET / 'records.json').read_text())['records'][0]
        row = next(r for r in record['relocations'] if r['symbol'].startswith('texts:'))
        verify.destination(target, record['start'], row)
        texts = row['symbol'][6:].split(' ')
        for i in range(len(texts)):
            changed = texts[:]
            changed[i] = '%02x' % (int(changed[i][:2], 16) ^ 1) + changed[i][2:]
            with self.assertRaises(verify.Failed):
                verify.destination(target, record['start'], dict(row, symbol='texts:' + ' '.join(changed)))

    def test_shard_lists_exactly_the_recorded_functions(self):
        records = json.loads((PACKET / 'records.json').read_text())['records']
        windows = json.loads(SHARD.read_text())['windows']
        self.assertEqual([(w['start'], w['end'], w['target_body_sha256']) for w in windows],
                         [(r['start'], r['end'], r['target_body_sha256']) for r in records])


if __name__ == '__main__':
    unittest.main()
