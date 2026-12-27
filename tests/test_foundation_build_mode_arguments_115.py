"""RE-015 (issue 3909): node 115 base build_mode argument summary 0x1568de0, the candidate before the match."""
import hashlib
import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-015-node115-base-build-mode-arguments'


class BuildModeArgumentsTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.rec = json.loads((PACKET / 'records.json').read_text())

    def test_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-015-node115-base-build-mode-arguments/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'build.sh', 'compare.py', 'extract.py', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/app/Cargo.toml', 'harness/app/src/main.rs', 'harness/base/Cargo.toml', 'harness/base/src/build_mode.rs', 'harness/base/src/lib.rs', 'harness/variants/asstr.rs', 'harness/variants/endstr.rs', 'harness/variants/inl.rs', 'harness/variants/into.rs', 'harness/variants/letexpr.rs', 'harness/variants/mutarg.rs', 'harness/variants/neg.rs', 'harness/variants/open_range.rs', 'harness/variants/pubfn.rs', 'harness/variants/rsplit_once.rs', 'harness/variants/shadow.rs', 'harness/variants/split_at.rs', 'harness/variants/strfrom.rs', 'harness/variants/to_string.rs', 'offline.log', 'ours.bin', 'records.json', 'sweep.sh'])
        for line in (PACKET / 'MANIFEST.sha256').read_text().splitlines():
            want, rel = line.split('  ', 1)
            self.assertEqual(hashlib.sha256((PACKET / rel).read_bytes()).hexdigest(), want, rel)

    def test_records_reproduce(self):
        r = subprocess.run([sys.executable, str(PACKET / 'extract.py'), '--check'], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)

    def test_stated_numbers(self):
        r = self.rec
        self.assertEqual((r['start'], r['end'], r['node_size'], r['ours_size']), ('0x1568de0', '0x156971c', 2364, 2399))
        self.assertEqual((r['node_instructions'], r['ours_instructions'], r['mnemonic_lcs'], r['operand_exact_lcs']),
                         (538, 539, 497, 294))
        self.assertEqual(r['frame'], ['sub rsp,0x128', 'sub rsp,0x128'])
        self.assertFalse(r['matched'])

    def test_window_has_the_later_match(self):
        """RE-006-node115-transport-4of4-dec24-build-mode-initializer replaced the candidate of this packet."""
        rows = [w for p in sorted((ROOT / 'research/byte-windows').glob('*.json'))
                for w in json.loads(p.read_text())['windows'] if w['start'] == 0x1568de0]
        self.assertEqual(len(rows), 1)
        w, = rows
        self.assertEqual((w['end'], w['component'], w.get('comparison_mode')), (0x156971c, 'foundation', None))
        self.assertEqual({w['target_body_sha256'], w['source']['body_sha256']}, {self.rec['node_sha256']})


if __name__ == '__main__':
    unittest.main()
