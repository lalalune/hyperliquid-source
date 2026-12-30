"""RE-004 (#3908): partial evidence and canonical ownership for fold 0x37bf640."""
import hashlib
import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-004-node115-token-amount-fold'
CANONICAL_PACKET = ROOT / 'research/work-items/RE-004-i3908-a-perp-amounts'
CANONICAL_ID = 'node115-assets-a-perp-amounts-37bf640'
NODE = ROOT / 'artifacts/node/115/hl-node'
START, END = 0x37bf640, 0x37bf82b
SLICE_SHA256 = '4b0737c83b638067b9677c8f268a45050f5e431278165065e4d127d3c8797856'

sys.path.insert(0, str(ROOT / 'tools'))
import byte_progress  # noqa: E402


class TokenAmountFoldPartialTest(unittest.TestCase):
    def test_manifest_digests(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*").removeprefix("./") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-004-node115-token-amount-fold/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip() and not line.strip().startswith("#")), ['README.md', 'compare.py', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/bin/Cargo.toml', 'harness/bin/src/main.rs', 'harness/l1/Cargo.toml', 'harness/l1/src/lib.rs', 'harness/l1/src/tm.rs', 'offline.log', 'variants.sh'])
        lines = (PACKET / 'MANIFEST.sha256').read_text(encoding='utf-8').splitlines()
        self.assertGreaterEqual(len(lines), 8)
        for line in lines:
            digest, name = line.split('  ', 1)
            data = (PACKET / name).read_bytes()
            self.assertEqual(hashlib.sha256(data).hexdigest(), digest, name)

    def test_logged_result_is_partial(self):
        log = (PACKET / 'offline.log').read_text(encoding='utf-8')
        self.assertIn('== target 0x37bf640 compiled size 491 target size 491', log)
        self.assertIn('relocation_qualified False raw_equal_bytes 453 non_relocation_difference_bytes 12', log)
        self.assertIn('compiled size 501 target size 491', log)
        self.assertIn('raw_equal_bytes 428', log)
        self.assertIn(SLICE_SHA256, log)
        readme = (PACKET / 'README.md').read_text(encoding='utf-8')
        self.assertIn('PARTIAL, no window', readme)
        self.assertFalse((PACKET / 'windows.json').exists())

    def test_target_slice_digest(self):
        if not NODE.is_file():
            self.skipTest('node #115 artifact not present')
        data = NODE.read_bytes()
        self.assertEqual(hashlib.sha256(data[START - 0x1000:END - 0x1000]).hexdigest(), SLICE_SHA256)

    def test_canonical_window_is_the_only_claimant(self):
        """The superseding qualified packet owns one row; the partial still owns none."""
        reg = byte_progress.load_registry(ROOT)['windows']
        overlaps = [w for w in reg if w.get('target') == 'node115'
                    and w['start'] < END and START < w['end']]
        self.assertEqual([w['id'] for w in overlaps], [CANONICAL_ID])
        window = overlaps[0]
        prior = window.get('prior_candidate', window)
        packet = str(CANONICAL_PACKET.relative_to(ROOT))
        self.assertEqual((window['start'], window['end']), (START, END))
        self.assertEqual(window['target_body_sha256'], SLICE_SHA256)
        self.assertEqual(prior['evidence'], packet + '/README.md')
        self.assertEqual(prior['source']['path'], packet + '/bodies.bin')
        self.assertEqual(prior['relocations']['path'], packet + '/records.json')

        records = json.loads((CANONICAL_PACKET / 'records.json').read_text(encoding='utf-8'))
        fold = records['functions'][0]
        self.assertEqual((fold['start'], fold['fde']['end']), (START, END))
        self.assertEqual(fold['target_sha256'], SLICE_SHA256)
        self.assertEqual(prior['source']['body_sha256'], fold['compiled_sha256'])
        self.assertEqual(prior['relocations']['pointer'], ['functions', 0, 'relocations'])
        self.assertTrue(fold['comparison']['relocation_qualified'])
        self.assertEqual(fold['comparison']['non_relocation_difference_offsets'], [])


if __name__ == '__main__':
    unittest.main()
