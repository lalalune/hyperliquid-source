"""RE-015 (issue 3909): node 115 four unit-enum visit_bytes readers, relocation-qualified rebuild."""
import hashlib
import importlib.util
import json
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-015-node115-enum-visit-bytes'
SPEC = importlib.util.spec_from_file_location('re015_enum_visit_bytes_verify', PACKET / 'verify.py')
verify = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(verify)


class EnumVisitBytesTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.rec = json.loads((PACKET / 'records.json').read_text())

    def test_manifest(self):
        for line in (PACKET / 'MANIFEST.sha256').read_text().splitlines():
            want, rel = line.split('  ', 1)
            self.assertEqual(hashlib.sha256((PACKET / rel).read_bytes()).hexdigest(), want, rel)

    def test_records_reproduce(self):
        self.assertEqual(verify.analyze(), self.rec)

    def test_operands(self):
        got = [(f['start'], f['size'], f['raw_equal_bytes'], f['relocation_qualified'], f['masked_equal_twins']) for f in self.rec['functions']]
        self.assertEqual(got, [('0x22e1f90', 316, 295, True, []), ('0x22dc0f0', 403, 376, True, []),
                               ('0x22dc350', 203, 180, True, []), ('0x22e0410', 259, 236, True, [])])
        for f in self.rec['functions']:
            bad = [o['node']['to'] for o in f['operands'] if not o['equal']]
            self.assertEqual([(len(bad), b['kind'], b['size']) for b in bad], [(2, 'function', 165)] * 2)

    def test_corrupted_body_is_rejected(self):
        f = self.rec['functions'][0]
        ours = bytearray((PACKET / 'ours.bin').read_bytes())
        node = verify.Elf((ROOT / verify.NODE).read_bytes()).read(int(f['start'], 16), f['size'])
        ours[33] ^= 1
        self.assertFalse(verify.byte_progress.compare(bytes(ours[:f['size']]), node, f['relocations'])['relocation_qualified'])

    def test_registered_once(self):
        shards = {n: json.loads((ROOT / f'research/byte-windows/fp-{n}.json').read_text())['windows'] for n in ('risk', 'constants')}
        owners = [('risk', 'risk'), ('constants', 'evm'), ('constants', 'evm'), ('constants', 'node-runtime')]
        for f, (shard, owner) in zip(self.rec['functions'], owners):
            w, = [w for s in shards.values() for w in s if w['start'] == int(f['start'], 16)]
            self.assertIn(w, shards[shard])
            self.assertEqual((w['end'], w['component'], w['target_body_sha256']), (int(f['end'], 16), owner, f['node_sha256']))
            self.assertEqual(w['source']['body_sha256'], f['ours_sha256'])


if __name__ == '__main__':
    unittest.main()
