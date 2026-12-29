#!/usr/bin/env python3
"""Shard research/byte-windows.json into compact <=10 MiB shard files under research/byte-windows/.

Keeps research/byte-windows.json as a compact index (<1 MiB) with:
  - all top-level metadata (`schema_version`, `reviewed_on`, `scope`, `attribution`,
    `canonical_candidates`, `targets`, `evidence_sha256`),
  - `"shards": [...]` listing repo-relative shard files (`{"schema_version":1,"windows":[...]}`),
  - `"windows": []` so legacy writers appending inline entries continue to work.

The whole shard plan is built and validated before anything is written,
deleted or created: component/dependency names become filenames, so a name
carrying a path separator, two groups planning the same shard file (a
chunked `a` beside a component `a-01`, a large dependency `other` beside
the tiny-dependency `dep-other` bucket), a shard directory resolving
outside the repository or over the index itself, a symlinked or directory
shard target, and a single window too large for the shard cap are all
refused with the registry untouched, instead of overwriting a planned
shard, writing or deleting outside the shard directory, or leaving new
shard contents under an index that still describes the old registry.
Stale shards are removed only after the new index is written, so a
failure cannot leave the index pointing at a deleted shard.
"""
import argparse
import json
import os
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(Path(__file__).resolve().parent))
import byte_progress
import tempfile


def _atomic_write_text(path, data, **kwargs):
    """Write text via a same-directory temp file + os.replace.

    Path.write_text truncates the destination in place first, so a crash,
    kill or disk-full mid-write destroys the previous evidence file and
    leaves a partial one behind. This keeps the old file intact until the
    new content is complete, then swaps it in atomically.
    """
    fd, temporary = tempfile.mkstemp(
        dir=str(path.parent), prefix=path.name + ".", suffix=".tmp")
    try:
        with os.fdopen(fd, "w", **kwargs) as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        try:
            mode = os.stat(path).st_mode & 0o777
        except OSError:
            mode = 0o644
        os.chmod(temporary, mode)
        os.replace(temporary, path)
    except BaseException:
        try:
            os.unlink(temporary)
        except OSError:
            pass
        raise
    return len(data)


def _atomic_write_bytes(path, data):
    """Bytes twin of _atomic_write_text (see its docstring)."""
    fd, temporary = tempfile.mkstemp(
        dir=str(path.parent), prefix=path.name + ".", suffix=".tmp")
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        try:
            mode = os.stat(path).st_mode & 0o777
        except OSError:
            mode = 0o644
        os.chmod(temporary, mode)
        os.replace(temporary, path)
    except BaseException:
        try:
            os.unlink(temporary)
        except OSError:
            pass
        raise
    return len(data)

MAX_SHARD_BYTES = 9 * 1024 * 1024  # 9 MiB target cap (<10% of GitHub's 100 MiB GH001 limit)
SMALL_DEP_THRESHOLD = 100 * 1024   # Group tiny dependencies into dep-other.json


def _require(ok, message):
    # A non-bool condition (1, 'false') passed as a checked fact,
    # and a non-str message rode into ValueError unchecked.
    if type(ok) is not bool or type(message) is not str:
        raise ValueError('_require requires exact bool condition and str message')
    if not ok:
        raise ValueError(message)


def _group_name(kind, name):
    """A component/dependency name that is safe to embed in a shard filename."""
    _require(bool(isinstance(name, str) and name
             and '/' not in name and '\\' not in name
             and name not in ('.', '..')
             and all(ord(char) >= 32 and ord(char) != 127 for char in name)),
             f'byte registry {kind} is not a shard-safe name: {name!r}')
    return name


def _contained_dir(root, relative):
    """Resolve the shard directory, refusing anything outside the repository.

    Shard paths are recorded in the index, so the directory must be spelled
    repo-relative; where it resolves (``..`` segments, symlinks) must stay
    inside the repository, matching load_registry's read side. The writer
    deletes stale ``*.json`` files there, so it must never be the
    repository root itself.
    """
    _require(bool(isinstance(relative, (str, Path)) and str(relative)
             and not Path(relative).is_absolute()),
             f'byte shard directory is not repo-relative: {relative!r}')
    candidate = (root / relative).resolve()
    _require(candidate != root and candidate.is_relative_to(root),
             f'byte shard directory outside the repository: {relative}')
    return candidate, Path(relative).as_posix()


def shard_registry(root=ROOT, registry_rel='research/byte-windows.json',
                   shard_dir_rel='research/byte-windows', max_shard_bytes=MAX_SHARD_BYTES):
    _require(type(max_shard_bytes) is int and max_shard_bytes > 0,
             f'max_shard_bytes is not a positive byte count: {max_shard_bytes!r}')
    root = Path(root).resolve()
    registry = byte_progress.load_registry(root, registry_rel)
    windows = registry.get('windows', [])
    _require(isinstance(windows, list), 'byte registry "windows" is not a list of records')

    dep_groups = {}
    fp_groups = {}
    for w in windows:
        _require(isinstance(w, dict), f'byte registry window record is not an object: {w!r}')
        dep = w.get('dependency')
        if dep is not None:
            dep_groups.setdefault(_group_name('dependency', dep), []).append(w)
        else:
            _require('component' in w, f'byte registry window record has no component: {w!r}')
            fp_groups.setdefault(_group_name('component', w['component']), []).append(w)

    shard_dir, shard_dir_posix = _contained_dir(root, shard_dir_rel)
    registry_path = (root / registry_rel).resolve()
    _require(not registry_path.is_relative_to(shard_dir),
             'byte shard directory contains the registry index itself')
    # Writing the index truncates its inode: an index hardlinked
    # to another file would rewrite that file with the index
    # payload. (A hardlink to a planned shard is refused with
    # the shard targets below.)
    _require(not registry_path.is_file()
             or registry_path.stat().st_nlink == 1,
             'byte registry index is hardlinked')
    _require(not os.path.lexists(shard_dir) or shard_dir.is_dir(),
             f'byte shard directory is not a directory: {shard_dir_rel}')

    # Plan every shard payload before touching the filesystem. Grouping,
    # ordering and filenames are exactly the established layout; the plan
    # only adds the checks that used to fail (or silently overwrite)
    # halfway through the writes.
    planned = []       # (filename, payload)
    planned_names = {}  # case-folded filename -> filename

    def plan_shard(filename, rows):
        _require(len(filename.encode('utf-8')) <= 255,
                 f'planned byte shard filename is too long: {filename}')
        folded = filename.casefold()
        _require(folded not in planned_names,
                 f'two byte registry groups plan the same shard file: {filename}')
        payload = json.dumps({'schema_version': 1, 'windows': rows}, separators=(',', ':')) + '\n'
        _require(len(payload.encode('utf-8')) <= max_shard_bytes,
                 f'planned byte shard {filename} exceeds the {max_shard_bytes}-byte cap; '
                 'a single window record cannot be split across shards')
        planned_names[folded] = filename
        planned.append((filename, payload))

    def plan_chunked(prefix, rows):
        encoded = [json.dumps(w, separators=(',', ':')) for w in rows]
        total_est = sum(len(s) + 1 for s in encoded) + 40
        if total_est <= max_shard_bytes:
            plan_shard(f'{prefix}.json', rows)
            return
        chunks = []
        cur, cur_sz = [], 40
        for w, s in zip(rows, encoded):
            need = len(s) + 1
            if cur and cur_sz + need > max_shard_bytes:
                chunks.append(cur)
                cur, cur_sz = [], 40
            cur.append(w)
            cur_sz += need
        if cur:
            chunks.append(cur)
        for idx, chunk in enumerate(chunks, 1):
            plan_shard(f'{prefix}-{idx:02d}.json', chunk)

    # First-party shards grouped by component (sorted deterministically)
    for comp in sorted(fp_groups):
        plan_chunked(f'fp-{comp}', fp_groups[comp])

    # Dependency shards: group tiny deps into dep-other.json, chunk large deps <= max_shard_bytes
    other_deps = []
    for dep in sorted(dep_groups):
        rows = dep_groups[dep]
        est = sum(len(json.dumps(w, separators=(',', ':'))) + 1 for w in rows)
        if est < SMALL_DEP_THRESHOLD:
            other_deps.extend(rows)
        else:
            plan_chunked(f'dep-{dep}', rows)
    if other_deps:
        plan_chunked('dep-other', other_deps)

    # Existing entries the plan would write through or delete. A symlinked
    # shard target would rewrite whatever it points at, possibly outside
    # the repository; a directory or special file cannot hold a shard.
    # Stale entries are only regular files and symlinks: a stale directory
    # named *.json is not a shard and is left alone.
    written_files = {filename for filename, _ in planned}
    stale_files = []
    if shard_dir.is_dir():
        for filename in written_files:
            target = shard_dir / filename
            _require(not target.is_symlink()
                     and (not os.path.lexists(target) or target.is_file()),
                     f'planned byte shard target is not a regular file: {filename}')
            # A hardlinked target passes the symlink check but
            # write_text truncates the shared inode: a shard
            # hardlinked to the index (or to another planned
            # shard, or to any other file) is overwritten by the
            # index/second shard payload, leaving the index
            # listing a shard whose contents are not its windows
            # -- or rewriting a file outside the plan.
            _require(not os.path.lexists(target)
                     or target.stat().st_nlink == 1,
                     f'planned byte shard target is hardlinked: {filename}')
        for entry in sorted(shard_dir.glob('*.json')):
            if entry.name not in written_files and (entry.is_symlink() or entry.is_file()):
                stale_files.append(entry)

    shard_paths = [f'{shard_dir_posix}/{filename}' for filename, _ in planned]

    # Compact index with empty inline windows list; data_windows and other
    # metadata stay inline exactly as load_registry materialized them.
    index = {k: v for k, v in registry.items() if k not in ('windows', 'shards')}
    index['shards'] = shard_paths
    index['windows'] = []
    index_payload = json.dumps(index, separators=(',', ':')) + '\n'

    shard_dir.mkdir(parents=True, exist_ok=True)
    for filename, payload in planned:
        _atomic_write_text(shard_dir / filename, payload, encoding='utf-8')
    _atomic_write_text(root / registry_rel, index_payload, encoding='utf-8')
    # Remove stale shard files no longer referenced, after the index no
    # longer points at them.
    for stale in stale_files:
        stale.unlink()
    return {
        'index_bytes': len(index_payload.encode('utf-8')),
        'shard_count': len(shard_paths),
        'total_windows': len(windows),
        'shards': shard_paths,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--root', type=Path, default=ROOT)
    args = parser.parse_args()
    summary = shard_registry(args.root)
    print(json.dumps({k: v for k, v in summary.items() if k != 'shards'}, indent=2))


if __name__ == '__main__':
    main()
