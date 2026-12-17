"""Every first-party Cargo.lock must resolve offline as committed.

A crate can gain a dependency without its dependants' locks being updated. The
integrated node build uses --locked, so it then stops (2026-12-17, 11a5cc8550).
"""
from concurrent.futures import ThreadPoolExecutor
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]


def resolves(manifest, home):
    """Return Cargo's error, or None. Nothing is compiled."""
    env = {k: v for k, v in os.environ.items() if not k.startswith('CARGO')}
    run = subprocess.run(
        ['cargo', '+1.95.0', 'metadata', '--offline', '--locked', '--format-version', '1',
         '--manifest-path', str(manifest)],
        env={**env, 'CARGO_HOME': str(home)}, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
        stderr=subprocess.PIPE, text=True)
    return run.stderr if run.returncode else None


@unittest.skipUnless(shutil.which('cargo'), 'needs cargo')
class FirstPartyLocksResolve(unittest.TestCase):
    def test_every_lock_is_current_and_offline(self):
        tracked = subprocess.check_output(['git', 'ls-files', 'src'], cwd=ROOT, text=True).splitlines()
        locks = [ROOT / f for f in tracked if f.endswith('/Cargo.lock') and '/vendor/' not in f]
        self.assertGreater(len(locks), 350)
        with tempfile.TemporaryDirectory() as home, ThreadPoolExecutor(8) as pool:
            errors = pool.map(lambda lock: resolves(lock.with_name('Cargo.toml'), home), locks)
            failed = {str(lock.parent.relative_to(ROOT)): e for lock, e in zip(locks, errors) if e}
        self.assertEqual(failed, {})

    def test_a_missing_dependency_is_reported(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp = Path(tmp)
            for name, dependency in (('a', 'b = { path = "../b" }'), ('b', '')):
                (tmp / name / 'src').mkdir(parents=True)
                (tmp / name / 'src/lib.rs').touch()
                (tmp / name / 'Cargo.toml').write_text(
                    f'[package]\nname = "{name}"\nversion = "0.1.0"\n[workspace]\n[dependencies]\n{dependency}\n')
            lock = 'version = 4\n\n[[package]]\nname = "a"\nversion = "0.1.0"\n'
            (tmp / 'a/Cargo.lock').write_text(lock)
            self.assertIn('--locked', resolves(tmp / 'a/Cargo.toml', tmp / 'home'))


if __name__ == '__main__':
    unittest.main()
