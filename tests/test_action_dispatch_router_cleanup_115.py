"""RE-010 #3924. End-clock cleanup in the three remaining router copies."""
import hashlib
import json
from pathlib import Path
import runpy
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-010-node115-router-cleanup-ranges'
v = runpy.run_path(str(PACKET / 'replay.py'))
u = v['unwind']


class CleanupRecords(unittest.TestCase):
    def test_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*").removeprefix("./") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-010-node115-router-cleanup-ranges/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip() and not line.strip().startswith("#")), ['../../../tests/test_action_dispatch_router_cleanup_115.py', 'README.md', 'frames.json', 'offline.log', 'replay.py'])
        for line in (PACKET / 'MANIFEST.sha256').read_text().splitlines():
            digest, name = line.split(None, 1)
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)

    def test_compiler_and_counterexamples(self):
        saved = json.loads((PACKET / 'frames.json').read_text())
        self.assertEqual(saved['target_sha256'], u.SHA256)
        self.assertEqual([r['start'] for r in saved['rows']], [0x54a2f90, 0x54a3a00, 0x55faa80])
        self.assertEqual([r['calls']['calls_checked'] for r in saved['rows']], [99, 99, 97])
        self.assertEqual([r['mutations_rejected'] for r in saved['rows']], [133, 133, 137])
        self.assertEqual(json.loads(json.dumps(v['run']())), saved)


class CleanupControls(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.image = u.load_target()
        guard = runpy.run_path(str(v['GUARD'] / 'verify.py'))
        cls.obj = guard['d'].Object(v['build'](guard, True, True))
        cls.prior = v['references']()

    def cases(self):
        for start, _, _, begin, pad, terminate in v['ROUTERS']:
            frame = self.image.frame(start)
            body = self.image.body(start, frame['range'])
            _, source, _, refs = self.obj.function('central' if start != 0x55faa80 else 'timed')
            yield frame, body, (start, begin, pad, terminate, refs), source

    def test_shortened_span_and_wrong_landing(self):
        for frame, body, args, _ in self.cases():
            start, begin, pad, terminate, _ = args
            for row in [(begin, 10, pad, 0), (begin, frame['sites'][1][1], terminate, 0)]:
                sites = list(frame['sites'])
                sites[1] = row
                with self.subTest(start=hex(start), row=row), self.assertRaisesRegex(ValueError, 'protected'):
                    v['check_sites'](dict(frame, sites=sites), body, *args)
            # The first clock must also lie inside a recorded zero-landing interval.
            with self.assertRaisesRegex(ValueError, 'call coverage'):
                v['check_sites'](dict(frame, sites=frame['sites'][1:]), body, *args)
            damaged = bytearray(body)
            damaged[terminate + 2] ^= 1
            with self.assertRaisesRegex(ValueError, 'cleanup slot'):
                v['check_sites'](frame, damaged, *args)

    def test_object_operand_and_placement(self):
        for _, body, (start, *_, refs), source in self.cases():
            pinned = self.prior[start]
            for at in [0, refs[0]['offset'], len(source) - 1]:
                damaged = bytearray(source)
                damaged[at] ^= 1
                with self.subTest(start=hex(start), at=at), self.assertRaises(ValueError):
                    v['check_text'](damaged, body, start, refs, pinned)
            fields = [dict(r) for r in pinned['relocations']]
            fields[0]['target_va'] = v['number'](fields[0]['target_va']) + 1
            with self.assertRaisesRegex(ValueError, 'placed text'):
                v['check_text'](source, body, start, refs, dict(pinned, relocations=fields))
            wrong = [dict(refs[0], symbol='wrong', method='wrong'), *refs[1:]]
            with self.assertRaisesRegex(ValueError, 'binding'):
                v['check_text'](source, body, start, wrong, pinned)


if __name__ == '__main__':
    unittest.main()
