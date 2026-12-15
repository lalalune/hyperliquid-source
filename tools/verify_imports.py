#!/usr/bin/env python3
"""Verify immutable imported files and source repository commit pins."""
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile

from artifacts import check

SETUP = 'run git submodule update --init --recursive'


def git(root, path, *args, env=None):
    # Inherited GIT_* variables (exported by git hooks, rebase or CI
    # wrappers) would redirect these commands at a different repository
    # or index than the pinned source. Drop them; the fresh-index check
    # passes its own GIT_INDEX_FILE explicitly and only that survives.
    source = os.environ if env is None else env
    explicit_index = source.get('GIT_INDEX_FILE') if env is not None else None
    env = {key: value for key, value in source.items()
           if not key.startswith('GIT_')}
    if explicit_index is not None:
        env['GIT_INDEX_FILE'] = explicit_index
    env['GIT_OPTIONAL_LOCKS'] = '0'
    try:
        return subprocess.check_output(['git', '-C', str(root / path), *args], text=True, stderr=subprocess.DEVNULL, env=env, encoding='utf-8').strip()
    except (subprocess.CalledProcessError, FileNotFoundError):
        raise ValueError(f'Unreadable pinned source: {path}; {SETUP}') from None


def _unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f'Duplicate key in provenance manifest: {key}')
        result[key] = value
    return result


def _contained_path(root, relative):
    path = Path(relative)
    if path.is_absolute() or path.drive or path.anchor or '..' in path.parts:
        raise ValueError(f'Manifest path escapes repository root: {relative}')
    resolved = (root / path).resolve()
    if resolved == root or not resolved.is_relative_to(root):
        raise ValueError(f'Manifest path escapes repository root: {relative}')
    return resolved


def _load(root, name):
    path = _contained_path(root, f'provenance/{name}')
    if not path.is_file():
        raise ValueError(f'Missing manifest: provenance/{name}')
    return json.loads(path.read_text(encoding='utf-8'), object_pairs_hook=_unique_object)


def verify(root):
    root = Path(root).resolve()
    manifest = _load(root, 'imports.json')
    if not isinstance(manifest, dict) or not isinstance(manifest.get('files'), list):
        raise ValueError('Invalid import manifest')
    if any(not isinstance(item, dict) or 'path' not in item
           or not isinstance(item['path'], str) or not item['path']
           for item in manifest['files']):
        raise ValueError('Invalid import manifest record')
    resolved_files = []
    seen_files = set()
    for item in manifest['files']:
        target = _contained_path(root, item['path'])
        if target in seen_files:
            raise ValueError('Duplicate path in imports manifest')
        seen_files.add(target)
        resolved_files.append((target, item))
    for target, item in resolved_files:
        check(target, item)
    sources = _load(root, 'sources.json')
    if not isinstance(sources, dict) or not isinstance(sources.get('repositories'), list):
        raise ValueError('Invalid sources manifest')
    resolved_sources = []
    seen_sources = set()
    for repo in sources['repositories']:
        if (not isinstance(repo, dict) or 'path' not in repo or 'commit' not in repo
                or not isinstance(repo['path'], str) or not repo['path']
                or os.path.normpath(repo['path']) == '.'):
            raise ValueError('Invalid source repository record')
        target = _contained_path(root, repo['path'])
        if target in seen_sources:
            raise ValueError('Duplicate path in sources manifest')
        seen_sources.add(target)
        resolved_sources.append((target, repo))
    for target, repo in resolved_sources:
        git_entry = target / '.git'
        if os.path.lexists(git_entry) and not git_entry.resolve().is_relative_to(target):
            raise ValueError(f'Manifest path escapes repository root: {repo["path"]}')
        if not git_entry.exists():
            raise ValueError(f'Missing pinned source: {repo["path"]}; {SETUP}')
        if git(root, repo['path'], 'rev-parse', 'HEAD') != repo['commit']:
            raise ValueError(f"Source commit mismatch: {repo['path']}")
        # A user's status display preference must not hide extra source inputs.
        if git(root, repo['path'], 'status', '--porcelain', '--untracked-files=all'):
            raise ValueError(f"Modified source reference: {repo['path']}")
        # The real index can hide changed tracked bytes with assume-unchanged
        # or skip-worktree. Compare HEAD through a fresh index without changing
        # the user's flags, stat cache, sparse checkout or split-index files.
        with tempfile.TemporaryDirectory(prefix='hl-source-index-') as temporary:
            env = dict(os.environ, GIT_INDEX_FILE=str(Path(temporary) / 'index'))
            options = ('-c', 'core.ignorestat=false', '-c', 'core.splitIndex=false')
            git(root, repo['path'], *options, 'read-tree', '--no-sparse-checkout', 'HEAD', env=env)
            if git(root, repo['path'], *options, 'status', '--porcelain', '--untracked-files=all', env=env):
                raise ValueError(f"Modified source reference: {repo['path']}")
    print(f"Verified {len(manifest['files'])} imported files and all pinned source repositories.")


if __name__ == '__main__':
    try:
        verify(Path(__file__).resolve().parents[1])
    except (ValueError, OSError) as error:
        print(f'verify_imports: {error}', file=sys.stderr)
        sys.exit(1)
