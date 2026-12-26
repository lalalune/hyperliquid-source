"""RE-001-i3929-small-listed-bodies: saved bodies, operands and registry rows against node #115."""
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-001-i3929-small-listed-bodies'
sys.path.insert(0, str(ROOT / 'tools'))
from byte_progress import load_registry  # noqa: E402
from packet_files import measure  # noqa: E402


class SmallListedBodies(unittest.TestCase):
    def test_saved_files(self):
        out = subprocess.run([sys.executable, '-B', PACKET / 'verify.py'], cwd=ROOT, check=True, capture_output=True, text=True)
        self.assertEqual(out.stdout, (PACKET / 'offline.log').read_text())

    def test_prediction_excludes_both_functions(self):
        import importlib.util
        import json
        import struct

        spec = importlib.util.spec_from_file_location('small_listed', PACKET / 'verify.py')
        probe = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(probe)
        read, fdes, slots, rodata = probe.image()

        def disjoint(va, size):
            for start, end in [(0x15d86b0, 0x15d8722), (0x2330440, 0x2330445)]:
                self.assertTrue(va + size <= start or va >= end, hex(va))
            return read(va, size)

        raw, report = probe.predict(disjoint, fdes, slots, rodata)
        self.assertEqual(raw, (PACKET / 'placed.bin').read_bytes())
        self.assertEqual(report, json.loads((PACKET / 'placement.json').read_bytes()))
        observer, jump = report['records']
        self.assertEqual(observer['destinations'], [0x469bb4, 0x4593e0, 0x64e1020, 0x64df508])
        self.assertEqual(jump['destinations'], [0x2392310])
        # The twin has identical bytes outside its relocations but calls a different map.
        other = b'\\xe9' + struct.pack('<i', 0x5869e80 - 0x2330445)
        self.assertNotEqual(other, read(0x2330440, 5))
        with self.assertRaisesRegex(SystemExit, 'visitor slots'):
            probe.predict(disjoint, fdes, {**slots, 0x6430218: 0x23303f0}, rodata)

        def moved(va, size):
            data = disjoint(va, size)
            if va == 0x517ac5a:
                return data[:4] + struct.pack('<i', 0x457668 - va - 8)
            return data

        # 0x457668 contains the same double. The other two loads must disagree.
        self.assertEqual(read(0x457668, 8), read(0x4593e0, 8))
        with self.assertRaisesRegex(SystemExit, 'threshold'):
            probe.predict(moved, fdes, slots, rodata)

    def test_registered(self):
        want = {0x15d86b0: 114, 0x59450a0: 3, 0x2330440: 5}
        rows = {w['start']: w for w in load_registry(ROOT)['windows'] if w['target'] == 'node115' and w['start'] in want}
        self.assertEqual({k: w['end'] - w['start'] for k, w in rows.items()}, want)
        for row in rows.values():
            self.assertTrue(measure(row)['raw_equal'], row['id'])
            if row['start'] != 0x59450a0:
                # A compact prior candidate inherits the current interval and target identity.
                candidate = row['prior_candidate']
                self.assertIn('source', candidate)
                self.assertIn('relocations', candidate)
                prior = measure({**row, **candidate})
                self.assertTrue(prior['relocation_qualified'])
                self.assertEqual(prior['raw_equal_bytes'], {0x15d86b0: 98, 0x2330440: 2}[row['start']])


if __name__ == '__main__':
    unittest.main()
