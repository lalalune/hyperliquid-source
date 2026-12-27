"""RE-015 (issue 3909): drop glue of the thread_spawn_forever monitor future 0x15e0270 in node 115."""
import hashlib
import importlib.util
import json
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-015-node115-supervision-monitor-drop'
SPEC = importlib.util.spec_from_file_location('re015_supervision_monitor_drop_verify', PACKET / 'verify.py')
verify = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(verify)


class SupervisionMonitorDropTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.rec = json.loads((PACKET / 'records.json').read_text())

    def test_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-015-node115-supervision-monitor-drop/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'build.sh', 'offline.log', 'rebuilt.bin', 'records.json', 'verify.py'])
        for line in (PACKET / 'MANIFEST.sha256').read_text().splitlines():
            want, rel = line.split('  ', 1)
            self.assertEqual(hashlib.sha256((PACKET / rel).read_bytes()).hexdigest(), want, rel)

    def test_records_reproduce(self):
        self.assertEqual(verify.analyze(), self.rec)
        c = self.rec['comparison']
        self.assertTrue(c['relocation_qualified'])
        self.assertEqual((c['bytes'], c['equal_non_relocation_bytes'], c['non_relocation_bytes']), (570, 482, 482))
        self.assertEqual(self.rec['expected_destinations_checked'], len(self.rec['relocations']))

    def test_corrupted_byte_is_rejected(self):
        code = bytearray((PACKET / 'rebuilt.bin').read_bytes())
        masked = set()
        for r in self.rec['relocations']:
            masked |= set(range(r['offset'], r['offset'] + 4))
        spot = next(i for i in range(len(code)) if i not in masked)
        code[spot] ^= 1
        rec = verify.analyze(bytes(code), self.rec['source_relocations'], 'x', 'x',
                             {k: v[0] for k, v in self.rec['callee_sizes'].items()})
        self.assertFalse(rec['comparison']['relocation_qualified'])

    def test_log_matches(self):
        log = (PACKET / 'offline.log').read_text()
        self.assertIn('ValueError: expected one 570-byte copy, found 0', log)
        self.assertIn('non-relocation equal 482/482, relocation_qualified True', log)

    def test_registered_once(self):
        rows = [w for p in sorted((ROOT / 'research/byte-windows').glob('*.json'))
                for w in json.loads(p.read_text())['windows'] if w['start'] <= 0x15E0270 < w['end']]
        self.assertEqual([w['id'] for w in rows], ['node115-foundation-supervision-monitor-drop-15e0270'])


if __name__ == '__main__':
    unittest.main()
