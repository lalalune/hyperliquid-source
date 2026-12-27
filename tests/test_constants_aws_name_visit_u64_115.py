"""RE-015 (issue 3909): node 115 AwsName visit_u64 0x14c1cb0, relocation-qualified rebuild."""
import hashlib
import importlib.util
import json
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-015-node115-aws-name-visit-u64'
SPEC = importlib.util.spec_from_file_location('re015_aws_name_visit_u64_verify', PACKET / 'verify.py')
verify = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(verify)


class AwsNameVisitU64Tests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.rec = json.loads((PACKET / 'records.json').read_text())

    def test_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-015-node115-aws-name-visit-u64/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'functions.json', 'offline.log', 'ours.bin', 'ours.json', 'records.json', 'verify.py'])
        for line in (PACKET / 'MANIFEST.sha256').read_text().splitlines():
            want, rel = line.split('  ', 1)
            self.assertEqual(hashlib.sha256((PACKET / rel).read_bytes()).hexdigest(), want, rel)

    def test_records_reproduce(self):
        self.assertEqual(verify.analyze(), self.rec)

    def test_operands(self):
        f, = self.rec['functions']
        self.assertEqual((f['size'], f['raw_equal_bytes'], f['relocation_qualified'], f['masked_equal_twins']), (637, 610, True, []))
        self.assertEqual([o['field'] for o in f['operands'] if not o['equal']], [607])
        self.assertEqual((f['operands'][0]['entries'], f['operands'][0]['distinct_targets']), (79, 79))

    def test_corrupted_body_is_rejected(self):
        f = self.rec['functions'][0]
        ours = bytearray((PACKET / 'ours.bin').read_bytes())
        node = verify.Elf((ROOT / verify.NODE).read_bytes()).read(int(f['start'], 16), f['size'])
        ours[33] ^= 1
        self.assertFalse(verify.byte_progress.compare(bytes(ours), node, f['relocations'])['relocation_qualified'])

    def test_registered_once(self):
        shard = json.loads((ROOT / 'research/byte-windows/fp-constants.json').read_text())
        w, = [w for w in shard['windows'] if w['start'] == 0x14C1CB0]
        f = self.rec['functions'][0]
        self.assertEqual((w['end'], w['component'], w['target_body_sha256']), (0x14C1F2D, 'constants', f['node_sha256']))
        self.assertEqual(w['source']['body_sha256'], f['ours_sha256'])


if __name__ == '__main__':
    unittest.main()
