import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tools'))
from byte_progress import compare, load_registry  # noqa: E402
from elf_index import sections  # noqa: E402

PACKET = ROOT / 'research/work-items/RE-005-node115-vecdeque-peer-size-encode'
TARGET = ROOT / 'artifacts/node/115/hl-node'
START, END = 0x5826f50, 0x5827110


class VecDequePeerSizeEncode115(unittest.TestCase):
    def test_registered_once_as_dependency(self):
        hits = [w for w in load_registry(ROOT)['windows']
                if w.get('target') == 'node115' and w['start'] < END and START < w['end']]
        self.assertEqual([(w['id'], w['component'], w.get('dependency')) for w in hits],
                         [('node115-re005-vecdeque-peer-size-encode-5826f50', 'node-runtime', 'vendored-crates')])

    @unittest.skipUnless(TARGET.is_file(), 'node 115 artifact not fetched')
    def test_committed_body_matches_outside_relocations(self):
        rec = json.loads((PACKET / 'records.json').read_text())['records'][0]
        body = (PACKET / 'bodies.bin').read_bytes()
        data = TARGET.read_bytes()
        sec = next(s for s in sections(data) if s['name'] == '.text')
        off = sec['offset'] + START - sec['address']
        c = compare(body, data[off:off + END - START], rec['relocations'])
        self.assertTrue(c['relocation_qualified'])
        self.assertEqual((c['equal_non_relocation_bytes'], c['non_relocation_bytes'], len(rec['relocations'])), (416, 416, 8))

    @unittest.skipUnless(TARGET.is_file(), 'node 115 artifact not fetched')
    def test_verify_reproduces_records(self):
        r = subprocess.run([sys.executable, '-B', str(PACKET / 'verify.py')], cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stderr[-2000:])
        self.assertIn('PASS 1 windows, 448 B', r.stdout)
        self.assertIn('non-reloc 416/416', r.stdout)


if __name__ == '__main__':
    unittest.main()
