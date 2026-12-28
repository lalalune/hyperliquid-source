#!/usr/bin/env python3
"""Verify immutable imported files and source repository commit pins.

Both provenance manifests are read whole through one validated reader
before any file is hashed or any pinned source is inspected: an empty
registry must not verify vacuously, a record's ``size`` must be the exact
non-negative int the manifest writes (never ``true`` or ``7411.0``, which
Python equality conflates with ``1``/``7411``), digests and commit pins
must carry their recorded lowercase-hex shapes, containers and strings
must be the exact dict/list/str types JSON decoding produces (never a
subclass whose accessors can spell a different manifest on re-read), and
non-JSON numbers
(``NaN``/``Infinity``/overflowing floats), duplicate keys, malformed
JSON and invalid UTF-8 are refused as one manifest error. Unknown fields
are tolerated for forward compatibility.
"""
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile

from artifacts import check
def _strip_strict(text, side="both"):
    """strip()/lstrip()/rstrip() refusing exotic whitespace padding.

    Built-in str.strip() with no argument also strips exotic Unicode
    whitespace -- \\v, \\f, \\x1c-\\x1f, \\x85, \\xa0, \\u1680,
    \\u2000-\\u200a, \\u2028, \\u2029, \\u202f, \\u205f and \\u3000
    (bytes.strip() also strips \\v and \\f) -- not only canonical
    space/tab/CR/LF. The evidence/manifest text trimmed in this tool
    is canonical ASCII text, so exotic padding around a record is
    silently eaten and the record is accepted as canonical instead
    of failing. Reject exotic whitespace in the padding being
    stripped; canonical text (and exotic characters in the interior,
    which strip() never touched) behaves exactly as strip() did.
    """
    if isinstance(text, str):
        exotic = ("\v\f\x1c\x1d\x1e\x1f\x85\xa0\u1680"
                  "\u2000\u2001\u2002\u2003\u2004\u2005\u2006\u2007"
                  "\u2008\u2009\u200a\u2028\u2029\u202f\u205f\u3000")
        lead = text[:len(text) - len(text.lstrip())]
        tail = text[len(text.rstrip()):]
        padding = (lead if side in ("both", "left") else "") + \
            (tail if side in ("both", "right") else "")
        bad = [ch for ch in padding if ch in exotic]
        if bad:
            raise ValueError(
                "text is padded with exotic whitespace %r; only "
                "canonical space/tab/CR/LF padding is accepted" % bad[0])
        if side == "left":
            return text.lstrip(" \t\r\n")
        if side == "right":
            return text.rstrip(" \t\r\n")
        return text.strip(" \t\r\n")
    if isinstance(text, (bytes, bytearray)):
        raw = bytes(text)
        lead = raw[:len(raw) - len(raw.lstrip())]
        tail = raw[len(raw.rstrip()):]
        padding = (lead if side in ("both", "left") else b"") + \
            (tail if side in ("both", "right") else b"")
        bad = [b for b in padding if b in (0x0B, 0x0C)]
        if bad:
            raise ValueError(
                "bytes are padded with exotic whitespace 0x%02x; only "
                "canonical space/tab/CR/LF padding is accepted" % bad[0])
        if side == "left":
            return raw.lstrip(b" \t\r\n")
        if side == "right":
            return raw.rstrip(b" \t\r\n")
        return raw.strip(b" \t\r\n")
    if side == "left":
        return text.lstrip()
    if side == "right":
        return text.rstrip()
    return text.strip()



SETUP = 'run git submodule update --init --recursive'
_SHA256 = re.compile(r'[0-9a-f]{64}\Z')
_COMMIT = re.compile(r'[0-9a-f]{40}\Z')


def git(root, path, *args, env=None):
    env = dict(os.environ if env is None else env, GIT_OPTIONAL_LOCKS='0')
    try:
        return _strip_strict(subprocess.check_output(['git', '-C', str(root / path), *args], text=True, stderr=subprocess.DEVNULL, env=env, encoding='utf-8'))
    except (subprocess.CalledProcessError, FileNotFoundError):
        raise ValueError(f'Unreadable pinned source: {path}; {SETUP}') from None


def _unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f'Duplicate key in provenance manifest: {key}')
        result[key] = value
    return result


def _reject_constant(token):
    raise ValueError(f'Non-JSON number in provenance manifest: {token}')


def _finite_float(token):
    value = float(token)
    if value != value or value in (float('inf'), float('-inf')):
        raise ValueError(f'Non-finite number in provenance manifest: {token}')
    return value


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
    try:
        text = path.read_text(encoding='utf-8')
    except UnicodeDecodeError as error:
        raise ValueError(f'Invalid manifest provenance/{name}: {error}') from None
    try:
        return json.loads(text, object_pairs_hook=_unique_object,
                          parse_constant=_reject_constant,
                          parse_float=_finite_float)
    except ValueError as error:
        if isinstance(error, json.JSONDecodeError):
            raise ValueError(f'Invalid manifest provenance/{name}: {error}') from None
        raise


def _optional_strings(record, fields, label):
    for field in fields:
        if field in record and type(record[field]) is not str:
            raise ValueError(f'Invalid {label} record')


def validate_imports(manifest):
    """Return the imports manifest unchanged, or refuse it whole."""
    if type(manifest) is not dict or type(manifest.get('files')) is not list:
        raise ValueError('Invalid import manifest')
    _optional_strings(manifest, ('source_root', 'imported_on'), 'import manifest')
    if not manifest['files']:
        raise ValueError('Invalid import manifest: no imported files recorded')
    for item in manifest['files']:
        if (type(item) is not dict
                or type(item.get('path')) is not str or not item['path']
                or type(item.get('sha256')) is not str
                or not _SHA256.match(item['sha256'])
                or type(item.get('size')) is not int or item['size'] < 0):
            raise ValueError('Invalid import manifest record')
        _optional_strings(item, ('origin', 'license'), 'import manifest')
    return manifest


def validate_sources(sources):
    """Return the sources manifest unchanged, or refuse it whole."""
    if type(sources) is not dict or type(sources.get('repositories')) is not list:
        raise ValueError('Invalid sources manifest')
    _optional_strings(sources, ('captured_on',), 'sources manifest')
    if not sources['repositories']:
        raise ValueError('Invalid sources manifest: no pinned repositories recorded')
    for repo in sources['repositories']:
        if (type(repo) is not dict
                or type(repo.get('path')) is not str or not repo['path']
                or os.path.normpath(repo['path']) == '.'
                or type(repo.get('commit')) is not str
                or not _COMMIT.match(repo['commit'])):
            raise ValueError('Invalid source repository record')
        _optional_strings(repo, ('url',), 'source repository')
    return sources


def verify(root):
    root = Path(root).resolve()
    # Validate both registries whole before hashing or inspecting
    # anything, so a malformed record is reported as itself rather than
    # after (or masked by) filesystem and git failures.
    manifest = validate_imports(_load(root, 'imports.json'))
    sources = validate_sources(_load(root, 'sources.json'))
    resolved_files = []
    seen_files = set()
    seen_inodes = set()
    for item in manifest['files']:
        target = _contained_path(root, item['path'])
        if target in seen_files:
            raise ValueError('Duplicate path in imports manifest')
        seen_files.add(target)
        # Resolved paths compare spellings, not files: a hardlink
        # alias is a different path to the same inode, so one
        # imported file listed under two hardlinked names verified
        # twice and inflated the pinned count. Identity is the
        # inode for files that exist; a missing file still fails
        # in check() below as itself.
        try:
            stat = target.stat()
        except OSError:
            stat = None
        if stat is not None:
            inode = (stat.st_dev, stat.st_ino)
            if inode in seen_inodes:
                raise ValueError('Duplicate path in imports manifest')
            seen_inodes.add(inode)
        resolved_files.append((target, item))
    resolved_sources = []
    seen_sources = set()
    for repo in sources['repositories']:
        target = _contained_path(root, repo['path'])
        if target in seen_sources:
            raise ValueError('Duplicate path in sources manifest')
        seen_sources.add(target)
        resolved_sources.append((target, repo))
    for target, item in resolved_files:
        check(target, item)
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
