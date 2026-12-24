"""Controls for reproduced-inventory write targets.

The regenerated inventory is compared against the imported record, so a
symlinked or hardlinked output name must not redirect regeneration onto
the linked file: linked to the imported record, the gate would compare
the record against itself; linked to the pinned binary, it would
overwrite the artifact it just verified.
"""
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))
import reproduce


def valid_inventory():
    return {
        'file_size': 105896032, 'elf_type': 'DYN (PIE)',
        'machine': 'x86-64', 'entry': '0x1419300',
        'sections': {'.text': 83719936}, 'has_symtab': False,
        'debug_sections': [], 'git_build_stamps': [], 'rustc_commits': [],
        'source_roots': [], 'first_party_crates': {},
        'first_party_files': {}, 'vendored_crates': {},
        'forked_crates': {}, 'std_deps': {}, 'registry_crates': {},
    }


class ReproduceWriteTargetTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        (self.root / 'research/imported').mkdir(parents=True)
        for name in ('hl-node-115', 'hl-visor'):
            (self.root / f'research/imported/{name}.inventory.json').write_text(
                json.dumps(valid_inventory()))
        self.out = self.root / 'work/reproduced'
        self.out.mkdir(parents=True)

    def run_main(self):
        def fake_run(command, **kwargs):
            if 'inv.py' in ' '.join(command):
                Path(command[-1]).write_text(json.dumps(valid_inventory()))
                return subprocess.CompletedProcess(command, 0, b'', b'')
            return subprocess.CompletedProcess(command, 0, b'', b'')
        with mock.patch.object(reproduce, 'root', self.root), \
                mock.patch.object(reproduce.subprocess, 'run', fake_run):
            reproduce.main()

    def test_symlinked_inventory_is_refused(self):
        expected = self.root / 'research/imported/hl-node-115.inventory.json'
        before = expected.read_text()
        (self.out / 'hl-node-115.inventory.json').symlink_to(expected)
        with self.assertRaisesRegex(ValueError, 'not a plain file|pinned'):
            self.run_main()
        self.assertEqual(expected.read_text(), before)

    def test_hardlinked_stdout_is_refused(self):
        outside = self.root / 'outside.txt'
        outside.write_text('pinned\n')
        os.link(outside, self.out / 'hl-visor.stdout')
        with self.assertRaisesRegex(ValueError, 'not a plain file'):
            self.run_main()
        self.assertEqual(outside.read_text(), 'pinned\n')

    def test_plain_outputs_still_reproduce(self):
        self.run_main()
        for name in ('hl-node-115', 'hl-visor'):
            self.assertTrue(
                (self.out / f'{name}.inventory.json').is_file())


if __name__ == '__main__':
    unittest.main()
