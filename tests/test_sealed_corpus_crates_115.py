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
        # The sealed rows call probe. Keep probe_physical unchanged.
        ('let pivot = keys[first];\n        if needle == pivot {',
         'let pivot = keys[first];\n        if false {'),
        ('let normalized = if head >= capacity {\n        head - capacity',
         'let normalized = if head >= capacity {\n        head - capacity + 1'),
    ],
    'node115-indirect-triplet-insert': [
        ('(i32, u32, u32) {\n    (key[0] as i32, ', '(u32, u32, u32) {\n    (key[0], '),
        (' < order(', ' <= order('),
        ('for i in k as usize..records.len()', 'for i in 1..records.len()'),
    ],
    'node115-four-word-prefix': [
        ('if next > limit {', 'if next >= limit {'),
        ('self.charged = reader.charged();', ''),
        ('0 => None,', '0 | 2 => None,'),
    ],
}
# Their target rows are read by unit tests inside lib.rs.
UNIT_CRATES = {
    'node115-decimal96-normalize': [('flags & 0x8000_0000', 'flags & 0')],
    'node115-exchange-freeze-prelude': [('&& target < height', '&& target <= height')],
    'node115-gossip-reload': [('v[0] as i32, v[1]', 'v[0], v[1]')],
    'node115-ipv6-groups': [('capacity - count >= 2', 'capacity - count >= 3')],
    'node115-limb-add-family': [('if count < 2 {', 'if count < 1 {')],
    'node115-margin-row': [('6 * u64::from(b.get())', '5 * u64::from(b.get())')],
    'node115-packed-millis': [('719_163', '719_162')],
    'node115-quantity-change': [('old != 0 && new == 0 && counter != 0', 'old != 0 && new == 0 && counter > 1')],
    'node115-quantity-preparation': [('let mut scale = 8;', 'let mut scale = 7;')],
    'node115-raw-threshold': [('if level < threshold {', 'if level <= threshold {')],
    'node115-snapshot-selectors': [('count >= 101', 'count >= 100')],
    'node115-spot-decimal': [('decimal > 8', 'decimal >= 8')],
    'node115-symbol-prefix': [('b"PURR"', 'b"PURS"')],
    'node115-u64-key-hash': [('8u64 << 56', '7u64 << 56')],
    'node115-weighted-fastfold': [('* 2 < (basis', '* 2 <= (basis')],
}

# Require the comparison itself in both directions, even when the crate
# also runs unrelated integration tests.
SEALED_TESTS = {
    'node115-ipv6-groups': 'groups::tests::native_group_and_memory_effect_rows',
    'node115-packed-millis': 'conversion::tests::frozen_native_rows_across_five_instances',
    'node115-wrapped-u64-search': 'every_sealed_row_matches_for_both_leaves',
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
        (self.root / 'src').mkdir()
        # four-word-prefix uses this real, separately tested reader crate.
        reader = Path('src/node115-u64-reader-state')
        (self.root / reader).symlink_to(ROOT / reader)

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
        command = [*CARGO, 'test', '--offline', '--locked', '--no-fail-fast', '--manifest-path',
                   str(crate / 'Cargo.toml')]
        built = subprocess.run([*command, '--no-run'], env=env, capture_output=True, text=True)
        self.assertEqual(built.returncode, 0, built.stderr)
        return subprocess.run(command, env=env, capture_output=True, text=True)

    def test_sources_match_every_sealed_row(self):
        for name in [*CRATES, *UNIT_CRATES]:
            with self.subTest(name):
                result = self.run_crate(name)
                self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
                expected = 'test every_sealed_row_matches' if name in CRATES else 'test tests::'
                if name in SEALED_TESTS:
                    expected = f'test {SEALED_TESTS[name]} ... ok'
                self.assertIn(expected, result.stdout)

    def test_wrong_sources_fail_the_comparison(self):
        for name, changes in [*CRATES.items(), *UNIT_CRATES.items()]:
            for change in changes:
                with self.subTest(name, change=change):
                    result = self.run_crate(name, change)
                    self.assertEqual(result.returncode, 101, result.stdout)
                    failed = r'every_sealed_row_matches\w*' if name in CRATES else r'\S+'
                    failed = SEALED_TESTS.get(name, failed)
                    self.assertRegex(result.stdout, rf'(?m)^test {failed} \.\.\. FAILED$')


if __name__ == '__main__':
    unittest.main()
