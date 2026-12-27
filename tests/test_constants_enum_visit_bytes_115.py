"""RE-015 (issue 3909): node 115 four unit-enum visit_bytes readers, relocation-qualified rebuild."""
import hashlib
import importlib.util
import json
import unittest
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
from packet_files import packet_row  # noqa: E402
PACKET = ROOT / 'research/work-items/RE-015-node115-enum-visit-bytes'
SPEC = importlib.util.spec_from_file_location('re015_enum_visit_bytes_verify', PACKET / 'verify.py')
verify = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(verify)


class EnumVisitBytesTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.rec = json.loads((PACKET / 'records.json').read_text())

    def test_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-015-node115-enum-visit-bytes/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip() and not line.strip().startswith("#")), ['README.md', 'functions.json', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/src/main.rs', 'offline.log', 'ours.bin', 'ours.json', 'records.json', 'verify.py'])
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
        # Resolve later placements before checking the recorded intermediate waves.
        waves = [('RE-007-i3916-risk-relocations-wave2', 20, 1, 312),
                 ('RE-011-i3918-evm-relocations-wave2', 0, 5, 384),
                 ('RE-011-i3918-evm-relocations-wave2', 1, 4, 188), None]
        image = verify.Elf((ROOT / verify.NODE).read_bytes())
        for i, (f, (shard, owner)) in enumerate(zip(self.rec['functions'], owners, strict=True)):
            start = int(f['start'], 16)
            w, = [w for s in shards.values() for w in s if w['start'] == start]
            self.assertIn(w, shards[shard])
            node = image.read(start, f['size'])
            self.assertEqual((w["component"], w["end"], w["target_body_sha256"]),
                             (owner, start + f["size"], f["node_sha256"]))
            if start == 0x22dc350:
                w = packet_row(w, "RE-009-i3910-evm34")
                base = 'research/work-items/RE-009-i3910-evm34'
                self.assertNotIn('relocations', w)
                self.assertEqual(w['evidence'], base + '/records.json')
                self.assertEqual(w['source'], dict(path=base + '/placed.bin', encoding='binary', offset=0,
                                                    length=203, body_sha256=f['node_sha256']))
                self.assertEqual((ROOT / w['source']['path']).read_bytes()[:203], node)
                self.assertEqual(w['component'], owner)
                self.assertEqual(w['target_body_sha256'], f['node_sha256'])
                self.assertEqual(w['end'], start + 203)
                w = w['prior_candidate']
            if waves[i]:
                name, index, count, raw = waves[i]
                w = packet_row(w, name)
                path = 'research/work-items/' + name
                self.assertEqual(w['evidence'], path + '/comparison.json')
                self.assertEqual(w['relocations'], dict(path=w['evidence'], pointer=['records', index, 'relocations']))
                r = json.loads((ROOT / w['evidence']).read_bytes())['records'][index]
                self.assertEqual((r['start'], r['end'], r['component']), (start, start + f['size'], owner))
                self.assertEqual(len(r['relocations']), count)
                pos = r['source_offset']
                self.assertEqual(w['source'], dict(path=path + '/placed.bin', encoding='binary', offset=pos,
                                                    length=f['size'], body_sha256=r['source_body_sha256']))
                body = (ROOT / w['source']['path']).read_bytes()[pos:pos + f['size']]
                self.assertEqual(hashlib.sha256(body).hexdigest(), r['source_body_sha256'])
                comparison = verify.byte_progress.compare(body, node, r['relocations'])
                self.assertTrue(comparison['relocation_qualified'])
                self.assertEqual(comparison['raw_equal_bytes'], raw)
                for key in ('start', 'end', 'id', 'component', 'target_body_sha256'):
                    self.assertEqual(w[key], w['prior_candidate'][key])
                w = w['prior_candidate']
            self.assertEqual((w['end'], w['component'], w['target_body_sha256']), (int(f['end'], 16), owner, f['node_sha256']))
            self.assertEqual(packet_row(w, PACKET.name)['source']['body_sha256'], f['ours_sha256'])


if __name__ == '__main__':
    unittest.main()
