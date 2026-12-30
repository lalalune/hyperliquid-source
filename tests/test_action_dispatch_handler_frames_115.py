"""RE-010 #3924. Check complete FDEs and retained compiler counterexamples."""
from contextlib import redirect_stdout
import hashlib
import io
import json
from pathlib import Path
import runpy
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-010-node115-dispatch-handler-frames'
v = runpy.run_path(str(PACKET / 'replay.py'))


class HandlerFrames(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.target = v['u'].load_target()
        cls.data = json.loads((PACKET / 'frames.json').read_text())

    def test_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*").removeprefix("./") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-010-node115-dispatch-handler-frames/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip() and not line.strip().startswith("#")), ['../../../tests/test_action_dispatch_handler_frames_115.py', 'README.md', 'cases.rs', 'frames.json', 'lookup.rs', 'offline.log', 'rebuild.py', 'replay.py'])
        for line in (PACKET / 'MANIFEST.sha256').read_text().splitlines():
            digest, name = line.split(None, 1)
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)

    def test_replay(self):
        with redirect_stdout(io.StringIO()):
            v['verify'](self.target, self.data)
        rows = self.data['rows']
        self.assertEqual(len(rows), 26)
        self.assertEqual(sum(r['comparison']['bytes'] for r in rows), 14552)
        self.assertEqual(sum(r['comparison']['raw_equal_bytes'] for r in rows), 13606)
        self.assertEqual(sum(r['comparison']['equal_non_relocation_bytes'] for r in rows), 13500)
        self.assertEqual(sum(len(r['fields']) for r in rows), 263)
        padding = {r['start'] for r in rows if r['result'] == 'padding'}
        self.assertEqual(padding, {0x2608f40, 0x420cba0, 0x55f3d50, 0x5869130})
        for row in rows:
            if row['start'] in padding:
                self.assertEqual(row['compiled_frame']['cfa'], row['target_frame']['cfa'] + '00000000')

    def test_fresh_selectors(self):
        v['build'].selectors()
        new = list(v['selectors'](self.target))
        self.assertEqual(len(new), 6)
        saved = [r for r in self.data['rows'] if 'baseline' in r]
        self.assertEqual(sorted(json.loads(json.dumps(new)), key=lambda r: r['start']), saved)
        for row in saved:
            if row['start'] in (0x5349d90, 0x5349ec0):
                sites = row['compiled_frame']['sites']
                self.assertEqual(sites[0], [0, 122, 0, 0])
                self.assertEqual(sites[1:], row['baseline']['sites'])
                self.assertEqual((row['slot'], row['pointee']), (0x64e6a68, 0x446af70))
            else:
                self.assertEqual(row['baseline_result'], 'padding')
            self.assertEqual(row['result'], 'equal')

    def test_damage_outside_operands_and_in_frame(self):
        for r in self.data['rows']:
            args = [self.target, r['start'], r['packet'], r['symbol']]
            frame = v['decode'](r['compiled_frame'])
            body = bytes.fromhex(r['body'])
            with self.subTest(start=hex(r['start'])):
                with self.assertRaisesRegex(ValueError, 'text outside operands'):
                    v['evidence'](*args, bytes([body[0] ^ 1]) + body[1:], r['fields'], frame)
                with self.assertRaisesRegex(ValueError, 'frame extent'):
                    v['evidence'](*args, body[:-1], r['fields'], frame)
                for key in ('cfa', 'cie', 'lsda'):
                    raw = frame[key]
                    if raw:
                        damaged = {**frame, key: raw[:-1] + bytes([raw[-1] ^ 1])}
                        with self.assertRaises(ValueError):
                            v['evidence'](*args, body, r['fields'], damaged)


if __name__ == '__main__':
    unittest.main()
