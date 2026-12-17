"""Replay sealed node #115 corpora through Cargo, with compiled wrong sources."""
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
CARGO = ['cargo', '+1.95.0']
# Each change is compiled and must fail the corpus comparison, not the build.
CRATES = {
    'node115-fee-window-scan': [
        ('current > previous', 'current >= previous'),
        ('current > previous', 'current.total_cmp(&previous).is_gt()'),
        ('remaining >= width', 'remaining > width'),
    ],
    'node115-fee-active-scaling': [
        ('word(raw, 0) == 1', 'word(raw, 0) != 0'),
        ('0x8000_0000_0000_0000', '0'),
        ('output[8..36].fill(None);', 'output[8..36].fill(Some(0));'),
        ('&raw[0x48..0x5c]', '&raw[0x48..0x5b]'),
    ],
    'node115-mixed-tuple-threshold': [
        ('a[0] as i32', 'a[0]'),
        ('left >= right', 'left > right'),
        ('saturating_add', 'wrapping_add'),
        ('5000', '5001'),
    ],
    'node115-adjacent-last': [
        ('KEY_BYTES: usize = 20', 'KEY_BYTES: usize = 19'),
        ('KEY_BYTES: usize = 20', 'KEY_BYTES: usize = 21'),
        ('records.swap(write - 1, read);', 'records[write - 1] = records[read];'),
    ],
    'node115-wrapped-u64-search': [
        ('keys[mid] <= needle', 'keys[mid] < needle'),
        ('if needle == pivot {', 'if false {'),
        ('head - capacity', 'head - capacity + 1'),
    ],
}


def cargo_available():
    try:
        return subprocess.run([*CARGO, '--version'], capture_output=True).returncode == 0
    except OSError:
        return False


@unittest.skipUnless(cargo_available(), 'Cargo 1.95.0 required; not a passing comparison')
class SealedCorpusCrates(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        # The tests read the packets through this repository-relative path.
        (self.root / 'research').symlink_to(ROOT / 'research')

    def run_crate(self, name, change=None):
        crate = self.root / 'src' / name
        shutil.rmtree(crate, ignore_errors=True)
        shutil.copytree(ROOT / 'src' / name, crate)
        if change:
            before, after = change
            source = (crate / 'lib.rs').read_text()
            self.assertEqual(source.count(before), 1, before)
            changed = source.replace(before, after)
            if before == 'a[0] as i32':
                changed = changed.replace('b[0] as i32', 'b[0]')
            (crate / 'lib.rs').write_text(changed)
        env = dict(os.environ, CARGO_TARGET_DIR=str(self.root / 'target'))
        command = [*CARGO, 'test', '--offline', '--locked', '--manifest-path',
                   str(crate / 'Cargo.toml')]
        built = subprocess.run([*command, '--no-run'], env=env, capture_output=True, text=True)
        self.assertEqual(built.returncode, 0, built.stderr)
        return subprocess.run(command, env=env, capture_output=True, text=True)

    def test_sources_match_every_sealed_row(self):
        for name in CRATES:
            with self.subTest(name):
                result = self.run_crate(name)
                self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
                self.assertIn('test every_sealed_row_matches', result.stdout)

    def test_wrong_sources_fail_the_comparison(self):
        for name, changes in CRATES.items():
            for change in changes:
                with self.subTest(name, change=change):
                    result = self.run_crate(name, change)
                    self.assertEqual(result.returncode, 101, result.stdout)
                    self.assertRegex(result.stdout, r'test every_sealed_row_matches\w* \.\.\. FAILED')


if __name__ == '__main__':
    unittest.main()
