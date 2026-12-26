import contextlib
import hashlib
import io
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))
import verify_imports


def _init_repo(directory):
    directory.mkdir(parents=True, exist_ok=True)
    subprocess.run(['git', 'init', '-q', str(directory)], check=True)
    subprocess.run(['git', '-C', str(directory), 'config', 'user.email', 't@example.invalid'], check=True)
    subprocess.run(['git', '-C', str(directory), 'config', 'user.name', 't'], check=True)
    (directory / 'file.txt').write_text('x', encoding='utf-8')
    subprocess.run(['git', '-C', str(directory), 'add', 'file.txt'], check=True)
    subprocess.run(['git', '-C', str(directory), 'commit', '-q', '-m', 'init'], check=True)
    return subprocess.check_output(['git', '-C', str(directory), 'rev-parse', 'HEAD'], text=True).strip()


def _file_record(path_str, data):
    return {
        'path': path_str,
        'size': len(data),
        'sha256': hashlib.sha256(data).hexdigest(),
    }


class VerifyImportsContainmentTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.base = Path(self.temp.name).resolve()
        self.root = self.base / 'repo'
        self.outside = self.base / 'outside'
        self.sibling_prefix = self.base / 'repo-outside'
        self.root.mkdir()
        self.outside.mkdir()
        self.sibling_prefix.mkdir()
        (self.root / 'provenance').mkdir()

        self.good_bytes = b'good'
        (self.root / 'good.txt').write_bytes(self.good_bytes)
        (self.root / 'sub').mkdir()
        (self.root / 'sub/good.txt').write_bytes(self.good_bytes)

        self.ext_bytes = b'external'
        self.ext_file = self.outside / 'pinned.txt'
        self.ext_file.write_bytes(self.ext_bytes)
        self.sibling_file = self.sibling_prefix / 'pinned.txt'
        self.sibling_file.write_bytes(self.ext_bytes)

        self.in_repo = self.root / 'refs/sub'
        self.in_commit = _init_repo(self.in_repo)
        self.ext_repo = self.outside / 'src'
        self.ext_commit = _init_repo(self.ext_repo)

    def _write_manifests(self, files=None, repositories=None):
        # An empty registry is refused: the half a control does not test is
        # one entry that verifies.
        if files is None:
            files = [_file_record('good.txt', self.good_bytes)]
        if repositories is None:
            repositories = [{'path': 'refs/sub', 'commit': self.in_commit}]
        (self.root / 'provenance/imports.json').write_text(
            json.dumps({'files': files}), encoding='utf-8')
        (self.root / 'provenance/sources.json').write_text(
            json.dumps({'repositories': repositories}), encoding='utf-8')

    def _verify(self):
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            verify_imports.verify(self.root)
        return buf.getvalue()

    def _symlink(self, link, target):
        try:
            link.symlink_to(target)
        except OSError:
            self.skipTest('symlinks unavailable')

    def test_valid_in_repo_manifests_pass(self):
        self._write_manifests(
            [_file_record('good.txt', self.good_bytes),
             _file_record('sub/good.txt', self.good_bytes)],
            [{'path': 'refs/sub', 'commit': self.in_commit}],
        )
        out = self._verify()
        self.assertIn('Verified 2 imported files', out)

    def test_import_traversal_and_absolute_paths_rejected(self):
        cases = [
            ('../outside/pinned.txt', self.ext_bytes),
            ('sub/../../outside/pinned.txt', self.ext_bytes),
            ('sub/../good.txt', self.good_bytes),
            (str(self.ext_file), self.ext_bytes),
            (str(self.root / 'good.txt'), self.good_bytes),
            ('.', self.good_bytes),
            ('./', self.good_bytes),
        ]
        for bad_path, payload in cases:
            with self.subTest(path=bad_path):
                self._write_manifests([_file_record(bad_path, payload)])
                with self.assertRaisesRegex(ValueError, 'escapes repository root'):
                    self._verify()

    def test_import_symlink_escapes_rejected(self):
        self._symlink(self.root / 'link_ext.txt', self.ext_file)
        self._symlink(self.root / 'link_rel.txt', Path('../outside/pinned.txt'))
        self._symlink(self.root / 'link_dir', self.outside)
        self._symlink(self.root / 'link_prefix.txt', self.sibling_file)
        self._symlink(self.root / 'link_broken.txt', self.outside / 'missing.txt')
        self._symlink(self.root / 'link_root', self.root)

        for bad_path in (
            'link_ext.txt',
            'link_rel.txt',
            'link_dir/pinned.txt',
            'link_prefix.txt',
            'link_broken.txt',
            'link_root',
        ):
            with self.subTest(path=bad_path):
                self._write_manifests([_file_record(bad_path, self.ext_bytes)])
                with self.assertRaisesRegex(ValueError, 'escapes repository root'):
                    self._verify()

    def test_source_traversal_and_absolute_paths_rejected(self):
        cases = [
            ('../outside/src', self.ext_commit),
            ('refs/../../outside/src', self.ext_commit),
            ('refs/../refs/sub', self.in_commit),
            (str(self.ext_repo), self.ext_commit),
            (str(self.in_repo), self.in_commit),
        ]
        for bad_path, commit in cases:
            with self.subTest(path=bad_path):
                self._write_manifests(repositories=[{'path': bad_path, 'commit': commit}])
                with self.assertRaisesRegex(ValueError, 'escapes repository root'):
                    self._verify()

    def test_source_symlink_escapes_rejected(self):
        self._symlink(self.root / 'refs/link_ext', self.ext_repo)
        self._symlink(self.root / 'refs/link_rel', Path('../../outside/src'))
        self._symlink(self.root / 'link_dir', self.outside)

        for bad_path in ('refs/link_ext', 'refs/link_rel', 'link_dir/src'):
            with self.subTest(path=bad_path):
                self._write_manifests(repositories=[{'path': bad_path, 'commit': self.ext_commit}])
                with self.assertRaisesRegex(ValueError, 'escapes repository root'):
                    self._verify()

    def test_source_symlink_to_repo_root_rejected(self):
        root_commit = _init_repo(self.root)
        self._symlink(self.root / 'refs/self', self.root)
        self._write_manifests(repositories=[{'path': 'refs/self', 'commit': root_commit}])
        with self.assertRaisesRegex(ValueError, 'escapes repository root'):
            self._verify()

    def test_source_external_git_entry_symlink_rejected(self):
        fake = self.root / 'refs/fake'
        fake.mkdir(parents=True)
        self._symlink(fake / '.git', self.ext_repo / '.git')
        self._write_manifests(repositories=[{'path': 'refs/fake', 'commit': self.ext_commit}])
        with self.assertRaisesRegex(ValueError, 'escapes repository root'):
            self._verify()

    def _make_gitfile_source(self, source_rel, gitdir_value, commit):
        source = self.root / source_rel
        source.mkdir(parents=True, exist_ok=True)
        (source / 'file.txt').write_text('x', encoding='utf-8')
        (source / '.git').write_text(f'gitdir: {gitdir_value}\n', encoding='utf-8')
        self._write_manifests(repositories=[{'path': source_rel, 'commit': commit}])

    def test_source_in_repo_submodule_gitfile_passes(self):
        meta = self.root / '.git/modules/refs/submod'
        meta.parent.mkdir(parents=True, exist_ok=True)
        sub = self.root / 'refs/submod'
        sub.mkdir(parents=True, exist_ok=True)
        subprocess.run(['git', 'init', '-q', f'--separate-git-dir={meta}', str(sub)], check=True)
        subprocess.run(['git', '-C', str(sub), 'config', 'user.email', 't@example.invalid'], check=True)
        subprocess.run(['git', '-C', str(sub), 'config', 'user.name', 't'], check=True)
        (sub / 'file.txt').write_text('x', encoding='utf-8')
        subprocess.run(['git', '-C', str(sub), 'add', 'file.txt'], check=True)
        subprocess.run(['git', '-C', str(sub), 'commit', '-q', '-m', 'init'], check=True)
        commit = subprocess.check_output(['git', '-C', str(sub), 'rev-parse', 'HEAD'], text=True).strip()
        (sub / '.git').write_text('gitdir: ../../.git/modules/refs/submod\n', encoding='utf-8')
        self._write_manifests(repositories=[{'path': 'refs/submod', 'commit': commit}])
        out = self._verify()
        self.assertIn('Verified 1 imported files', out)

    def test_source_external_gitfile_rejected(self):
        cases = [
            ('abs', str(self.ext_repo / '.git')),
            ('rel', '../../../outside/src/.git'),
        ]
        for label, gitdir_value in cases:
            with self.subTest(case=label):
                self._make_gitfile_source(f'refs/ext_{label}', gitdir_value, self.ext_commit)
                with self.assertRaisesRegex(ValueError, 'escapes repository root'):
                    self._verify()

    def test_source_in_target_symlink_to_external_gitfile_rejected(self):
        fake = self.root / 'refs/sym_gitfile'
        fake.mkdir(parents=True)
        (fake / 'dotgit').write_text(f'gitdir: {self.ext_repo / ".git"}\n', encoding='utf-8')
        self._symlink(fake / '.git', fake / 'dotgit')
        self._write_manifests(repositories=[{'path': 'refs/sym_gitfile', 'commit': self.ext_commit}])
        with self.assertRaisesRegex(ValueError, 'escapes repository root'):
            self._verify()

    def test_source_gitfile_via_symlink_to_outside_rejected(self):
        self._symlink(self.root / 'gitlink', self.ext_repo / '.git')
        self._make_gitfile_source('refs/via_sym', '../../gitlink', self.ext_commit)
        with self.assertRaisesRegex(ValueError, 'escapes repository root'):
            self._verify()

    def test_source_gitdir_commondir_escape_rejected(self):
        fake = self.root / 'refs/commondir_escape'
        fake.mkdir(parents=True)
        meta = self.root / '.git/modules/refs/commondir_escape'
        meta.mkdir(parents=True)
        (meta / 'HEAD').write_text(f'{self.ext_commit}\n', encoding='utf-8')
        (meta / 'commondir').write_text(f'{self.ext_repo / ".git"}\n', encoding='utf-8')
        (fake / '.git').write_text('gitdir: ../../.git/modules/refs/commondir_escape\n', encoding='utf-8')
        self._write_manifests(repositories=[{'path': 'refs/commondir_escape', 'commit': self.ext_commit}])
        with self.assertRaisesRegex(ValueError, 'escapes repository root'):
            self._verify()

    def test_source_git_dir_commondir_escape_rejected(self):
        fake = self.root / 'refs/dir_commondir_escape'
        fake.mkdir(parents=True)
        (fake / '.git').mkdir()
        (fake / '.git/HEAD').write_text(f'{self.ext_commit}\n', encoding='utf-8')
        (fake / '.git/commondir').write_text(f'{self.ext_repo / ".git"}\n', encoding='utf-8')
        self._write_manifests(repositories=[{'path': 'refs/dir_commondir_escape', 'commit': self.ext_commit}])
        with self.assertRaisesRegex(ValueError, 'escapes repository root'):
            self._verify()

    def test_source_linked_worktree_submodule_allowed_but_main_git_rejected(self):
        main_repo = self.outside / 'main'
        _init_repo(main_repo)
        wt = self.base / 'wt'
        subprocess.run(['git', '-C', str(main_repo), 'worktree', 'add', '-q', '-b', 'wt', str(wt)], check=True)
        (wt / 'provenance').mkdir()
        (wt / 'good.txt').write_bytes(self.good_bytes)
        meta = main_repo / '.git/modules/refs/wt_sub'
        meta.parent.mkdir(parents=True, exist_ok=True)
        sub = wt / 'refs/wt_sub'
        sub.mkdir(parents=True, exist_ok=True)
        subprocess.run(['git', 'init', '-q', f'--separate-git-dir={meta}', str(sub)], check=True)
        subprocess.run(['git', '-C', str(sub), 'config', 'user.email', 't@example.invalid'], check=True)
        subprocess.run(['git', '-C', str(sub), 'config', 'user.name', 't'], check=True)
        (sub / 'file.txt').write_text('x', encoding='utf-8')
        subprocess.run(['git', '-C', str(sub), 'add', 'file.txt'], check=True)
        subprocess.run(['git', '-C', str(sub), 'commit', '-q', '-m', 'init'], check=True)
        commit = subprocess.check_output(['git', '-C', str(sub), 'rev-parse', 'HEAD'], text=True).strip()
        (wt / 'provenance/imports.json').write_text(
            json.dumps({'files': [_file_record('good.txt', self.good_bytes)]}), encoding='utf-8')
        (wt / 'provenance/sources.json').write_text(
            json.dumps({'repositories': [{'path': 'refs/wt_sub', 'commit': commit}]}), encoding='utf-8')
        with contextlib.redirect_stdout(io.StringIO()):
            verify_imports.verify(wt)
        # Escaping to the parent repo's own .git directory or wt_gitdir stays rejected.
        (sub / '.git').write_text(f'gitdir: {main_repo / ".git"}\n', encoding='utf-8')
        with self.assertRaisesRegex(ValueError, 'escapes repository root'):
            verify_imports.verify(wt)
        wt_gitdir = (wt / '.git').read_text(encoding='utf-8')[len('gitdir:'):].strip()
        (sub / '.git').write_text(f'gitdir: {wt_gitdir}\n', encoding='utf-8')
        with self.assertRaisesRegex(ValueError, 'escapes repository root'):
            verify_imports.verify(wt)

    def test_source_non_file_commondir_rejected(self):
        fake = self.root / 'refs/dir_commondir'
        fake.mkdir(parents=True)
        (fake / '.git').mkdir()
        (fake / '.git/commondir').mkdir()
        self._write_manifests(repositories=[{'path': 'refs/dir_commondir', 'commit': self.in_commit}])
        with self.assertRaisesRegex(ValueError, 'Unreadable pinned source'):
            self._verify()

    def test_source_malformed_gitfile_rejected(self):
        cases = [
            b'not a gitfile\n',
            b'gitdir:   \n',
            b'gitdir: ../../.git/modules/x\x00evil\n',
            b'gitdir: ../../.git/modules/x\nextra\n',
            b'gitdir: ../../.git/modules/x\x0c/../../../outside\n',
            b'gitdir: \xff\xfe\n',
        ]
        for idx, content in enumerate(cases):
            with self.subTest(idx=idx):
                fake = self.root / f'refs/bad_{idx}'
                fake.mkdir(parents=True)
                (fake / '.git').write_bytes(content)
                self._write_manifests(repositories=[{'path': f'refs/bad_{idx}', 'commit': self.in_commit}])
                with self.assertRaisesRegex(ValueError, 'Unreadable pinned source'):
                    self._verify()

    def test_import_normalized_and_alias_duplicates_rejected(self):
        self._symlink(self.root / 'alias.txt', self.root / 'good.txt')
        cases = [
            ('good.txt', './good.txt'),
            ('sub/good.txt', 'sub//good.txt'),
            ('sub/good.txt', './sub/./good.txt'),
            ('good.txt', 'alias.txt'),
        ]
        for first, second in cases:
            with self.subTest(pair=(first, second)):
                self._write_manifests([
                    _file_record(first, self.good_bytes),
                    _file_record(second, self.good_bytes),
                ])
                with self.assertRaisesRegex(ValueError, 'Duplicate path in imports manifest'):
                    self._verify()

    def test_source_normalized_and_alias_duplicates_rejected(self):
        self._symlink(self.root / 'refs/alias', self.in_repo)
        cases = [
            ('refs/sub', 'refs/sub'),
            ('refs/sub', './refs/sub'),
            ('refs/sub', 'refs//sub'),
            ('refs/sub', 'refs/sub/'),
            ('refs/sub', 'refs/alias'),
        ]
        for first, second in cases:
            with self.subTest(pair=(first, second)):
                self._write_manifests(repositories=[
                    {'path': first, 'commit': self.in_commit},
                    {'path': second, 'commit': self.in_commit},
                ])
                with self.assertRaisesRegex(ValueError, 'Duplicate path in sources manifest'):
                    self._verify()

    def test_external_manifest_symlink_rejected(self):
        self._write_manifests()
        self._verify()
        manifest = self.root / 'provenance/imports.json'
        ext_manifest = self.outside / 'imports.json'
        manifest.rename(ext_manifest)
        self._symlink(manifest, ext_manifest)
        with self.assertRaisesRegex(ValueError, 'escapes repository root'):
            self._verify()

    def test_live_repository_passes(self):
        repo_root = Path(__file__).resolve().parents[1]
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            verify_imports.verify(repo_root)
        self.assertIn('Verified ', buf.getvalue())


if __name__ == '__main__':
    unittest.main()
