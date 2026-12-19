"""The hl-node image ships the licence notices of what its binary links (#3929, RR-05)."""
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / 'src/hl-node/collect-notices.sh'
PACKET = ROOT / 'research/work-items/RE-002-i3929-native-source-licenses'


class HlNodeNotices(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.tmp = Path(tmp.name)

    def collect(self, **shims):
        """Run the collector with the given commands replaced by shell scripts."""
        bin_dir = self.tmp / 'bin'
        bin_dir.mkdir()
        for name, body in shims.items():
            (bin_dir / name).write_text('#!/bin/sh\n' + body)
            (bin_dir / name).chmod(0o755)
        env = dict(os.environ, RUSTUP_TOOLCHAIN='1.95.0', PATH=f"{bin_dir}:{os.environ['PATH']}")
        return subprocess.run([SCRIPT, self.tmp / 'out'], cwd=ROOT, env=env, capture_output=True, text=True)

    def test_every_linked_package_has_its_notice(self):
        run = self.collect()
        self.assertEqual(run.returncode, 0, run.stderr)
        out = self.tmp / 'out'
        packages = (out / 'PACKAGES').read_text().split()
        self.assertTrue(packages)
        for package in packages:
            files = [p for p in (out / Path(package).name).rglob('*') if p.is_file()]
            self.assertTrue(files, package)
            for path in files:
                source = ROOT / package / path.relative_to(out / Path(package).name)
                self.assertEqual(path.read_bytes(), source.read_bytes())
        self.assertTrue(list(out.glob('secp256k1-sys-*/depend/secp256k1/COPYING')))
        self.assertEqual((out / 'LICENSE').read_bytes(), (ROOT / 'LICENSE').read_bytes())

        # Third-party packages the linker received from the Rust toolchain.
        rust = out / 'rust'
        std = ''.join(p.read_text() for p in rust.glob('*.html'))
        for name in (PACKET / 'linked-std-packages.txt').read_text().split():
            if name == 'addr2line':
                continue
            self.assertIn(f'📦 {name}-', std)
        # addr2line: the version Rust 1.95.0's library/Cargo.lock selects and #115 names.
        self.assertNotIn('📦 addr2line-', std)
        notices = ROOT / 'src/hl-node/notices/addr2line-0.25.1'
        for name in ('LICENSE-APACHE', 'LICENSE-MIT'):
            self.assertEqual((rust / 'addr2line-0.25.1' / name).read_bytes(), (notices / name).read_bytes())

    def test_image_contains_the_notices(self):
        dockerfile = (ROOT / 'src/hl-node/Dockerfile').read_text()
        self.assertIn('src/hl-node/collect-notices.sh /build/notices', dockerfile)
        self.assertIn('COPY --from=builder /build/notices /usr/share/doc/hl-node', dockerfile)

    def test_package_without_licence_file_is_rejected(self):
        crate = self.tmp / 'vendor/bare-1.0.0'
        crate.mkdir(parents=True)
        run = self.collect(cargo=f"echo 'bare v1.0.0 ({crate})'\n")
        self.assertNotEqual(run.returncode, 0)
        self.assertIn('bare-1.0.0 has no licence file', run.stderr)

    def test_failed_dependency_listing_is_rejected(self):
        self.assertNotEqual(self.collect(cargo='exit 101\n').returncode, 0)

    def test_other_toolchain_is_rejected(self):
        run = self.collect(rustc="echo 'rustc 1.96.0 (0 2026-05-28)'\n")
        self.assertNotEqual(run.returncode, 0)
        self.assertIn('update the standard library packages', run.stderr)


if __name__ == '__main__':
    unittest.main()
