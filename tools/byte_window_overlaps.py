#!/usr/bin/env python3
"""Print overlapping node115 windows across the byte-window registries.

Usage: python3 tools/byte_window_overlaps.py [GIT_REV]
Run from the repository root. With no argument it reads the worktree; with a
revision it reads that commit. Both registries are read whole: the code index
research/byte-windows.json, the companion research/data-windows.json when it
exists, and every shard either index lists. Empty output means no two
node115 windows overlap. Exit status is 1 when an overlap is printed and 2
when a registry is unreadable or malformed -- a malformed registry is never
a clean report.
"""
import json, subprocess, sys


def _exact_json_read_object(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError('json read requires unique object keys')
        obj[key] = value
    return obj


def _exact_json_read_constant(name):
    raise ValueError('json read refuses non-finite constant %s' % name)


def _exact_json_read_float(text):
    value = float(text)
    if value != value or value in (float('inf'), float('-inf')):
        raise ValueError('json read refuses non-finite numbers')
    return value


def _exact_json_read_check(value):
    if type(value) is str:
        try:
            value.encode('utf-8')
        except UnicodeEncodeError:
            raise ValueError('json read requires UTF-8 text') from None
    elif type(value) is dict:
        for key, item in value.items():
            _exact_json_read_check(key)
            _exact_json_read_check(item)
    elif type(value) is list:
        for item in value:
            _exact_json_read_check(item)
    return value


def _exact_json_read_text(text):
    if type(text) is bytes:
        text = text.decode('utf-8')
    if type(text) is not str:
        raise ValueError('json read requires exact str/bytes text')
    return text


def _exact_json_loads(text):
    return _exact_json_read_check(json.loads(
        _exact_json_read_text(text),
        object_pairs_hook=_exact_json_read_object,
        parse_constant=_exact_json_read_constant,
        parse_float=_exact_json_read_float))


def _exact_json_load(handle):
    return _exact_json_loads(handle.read())

from pathlib import PurePosixPath, PureWindowsPath

REG = 'research/byte-windows.json'
DATA_REG = 'research/data-windows.json'


def malformed(path, what):
    print(f'byte_window_overlaps: {path} {what}', file=sys.stderr)
    sys.exit(2)


class _Unreadable(Exception):
    """A registry path exists but cannot be read (not absent)."""

    def __init__(self, path):
        super().__init__(path)
        self.path = path


def _unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f'duplicate key {key!r}')
        result[key] = value
    return result


def _parse(path, raw):
    """One registry file judged by the reader contract (byte_progress).

    Duplicate keys must not shadow a whole "windows"/"shards" list, and
    malformed JSON is a clear exit 2, not a traceback. Schema-less legacy
    revisions stay readable (this tool takes a revision), but a recorded
    schema must be the reader's 1.
    """
    try:
        value = _exact_json_read_check(json.loads(_exact_json_read_text(raw), object_pairs_hook=_unique_object, parse_constant=_exact_json_read_constant, parse_float=_exact_json_read_float))
    except ValueError as error:
        malformed(path, f'is not valid JSON: {error}')
    if not isinstance(value, dict):
        malformed(path, 'registry is not an object')
    if 'schema_version' in value and not (
            type(value['schema_version']) is int
            and value['schema_version'] == 1):
        malformed(path, 'unknown schema_version')
    for member in ('windows', 'data_windows'):
        if member in value and not isinstance(value[member], list):
            malformed(path, f'"{member}" is not a list of records')
    return value


def _shards(path, registry, seen):
    """The shard paths one index lists, contained and listed once.

    The index's "shards" list is the registry: every other tool
    (byte_progress, byte_windows_io, registry_loss) reads exactly those
    files. A string "shards" value must not iterate single characters as
    paths, a repeated shard must not be read twice (its windows would
    overlap themselves) or silently deduplicated, and a shard listed by
    both indexes would double-count every window it holds.
    """
    shards = registry.get('shards', [])
    if not isinstance(shards, list) or not all(
            isinstance(shard, str) for shard in shards):
        malformed(path, '"shards" is not a list of paths')
    for shard in shards:
        parts = PurePosixPath(shard).parts
        # Only the canonical spelling names a shard: "./s.json",
        # "a//b.json", "a/./b.json" and "s.json/" read the same file
        # as "s.json"/"a/b.json", so an alias listed beside the
        # canonical path (or aliasing an index itself, e.g.
        # "./research/byte-windows.json") slipped past the
        # listed-once and index checks below and was read twice.
        if (not shard or not parts
                or PurePosixPath(shard).as_posix() != shard
                or shard in (REG, DATA_REG) or '..' in parts
                or PurePosixPath(shard).is_absolute()
                or PureWindowsPath(shard).drive
                or PureWindowsPath(shard).anchor
                or '\\' in shard
                or any(ord(c) < 32 or ord(c) == 127 for c in shard)):
            malformed(path, f'shard path escapes the repository: {shard!r}')
        if shard.casefold() in seen:
            malformed(path, f'duplicate shard: {shard}')
        seen.add(shard.casefold())
    return shards


def _extents(path, registry, windows_required, ids):
    """Validated (start, end, id, path) for the node115 rows of one file.

    Every row is judged, whatever its target: a row without a non-empty
    string id and target was silently excluded from the sweep, a repeated
    id hid one of the two windows behind the other, and a data row's
    address/size was trusted (or its start/end silently overwritten) even
    when the extent it synthesized was empty or inverted.
    """
    if windows_required and 'windows' not in registry:
        malformed(path, 'shard has no windows list')
    out = []
    rows = [(row, False) for row in registry.get('windows', [])]
    rows += [(row, True) for row in registry.get('data_windows', [])]
    for row, data in rows:
        if not isinstance(row, dict):
            malformed(path, 'window record is not an object')
        wid = row.get('id')
        if not isinstance(wid, str) or not wid:
            malformed(path, 'window record without a non-empty string id')
        if wid in ids:
            malformed(path, f'duplicate window id: {wid}')
        ids.add(wid)
        target = row.get('target')
        if not isinstance(target, str) or not target:
            malformed(path, f'window {wid} has no target')
        if data:
            address, size = row.get('address'), row.get('size')
            if not (type(address) is int and type(size) is int
                    and address >= 0 and size > 0
                    and 'start' not in row and 'end' not in row):
                malformed(path, f'data window {wid} has malformed '
                                f'address/size [{address!r}, {size!r})')
            start, end = address, address + size
        else:
            start, end = row.get('start'), row.get('end')
            # An inverted, empty or negative window can never overlap
            # anything in the sweep below, so it read as a clean report
            # while hiding whatever it was meant to cover.
            if type(start) is not int or type(end) is not int \
                    or start < 0 or end <= start:
                malformed(path, f'window {wid} has malformed range '
                                f'[{start!r}, {end!r})')
        if target == 'node115':
            out.append((start, end, wid, path))
    return out


def collect(read):
    """All node115 extents from both registries and every listed shard.

    The companion data registry lists its own shards (183 files holding
    most data windows); reading only the companion file itself left every
    window in those shards outside the overlap check.
    """
    index_text = read(REG)
    if index_text is None:
        return None
    seen = {REG.casefold(), DATA_REG.casefold()}
    queue = []
    ids = set()
    ws = []
    for path, raw in ((REG, index_text), (DATA_REG, read(DATA_REG))):
        if raw is None:
            continue
        registry = _parse(path, raw)
        ws += _extents(path, registry, False, ids)
        queue += _shards(path, registry, seen)
    for shard in queue:
        raw = read(shard)
        if raw is None:
            malformed(shard, 'listed but not readable')
        registry = _parse(shard, raw)
        if registry.get('shards'):
            # Only an index lists shards; a nested list was silently
            # ignored, leaving every window it named unchecked.
            malformed(shard, 'only a registry index may list shards')
        ws += _extents(shard, registry, True, ids)
    return ws


def main(argv):
    if len(argv) > 2:
        print('usage: byte_window_overlaps.py [GIT_REV]', file=sys.stderr)
        return 2
    rev = argv[1] if len(argv) > 1 else None

    def read(path):
        if rev:
            r = subprocess.run(['git', 'show', f'{rev}:{path}'],
                               capture_output=True)
            return r.stdout if r.returncode == 0 else None
        try:
            return open(path, 'rb').read()
        except FileNotFoundError:
            # Absent is the documented optional-companion case
            # (and, for the main index, the not-readable report
            # below). Any other OSError -- a directory where the
            # companion registry should be, a permission error --
            # means the registry exists but cannot be read:
            # folding it into "absent" produced the documented
            # clean result (empty output, exit 0) while every
            # window in that registry went unchecked.
            return None
        except OSError:
            raise _Unreadable(path) from None

    # An unreadable registry must not read as "no overlaps": a mistyped
    # revision (or a missing index) previously produced empty output and
    # exit 0, the documented clean result.
    # An explicitly empty revision is still a revision argument:
    # `if rev:` folded "" into the no-argument worktree read, so
    # a caller passing an empty rev (an unset variable) got the
    # worktree report -- possibly the clean exit 0 -- instead of
    # the unknown-revision error for the revision it named.
    if rev is not None:
        r = subprocess.run(
            ['git', 'rev-parse', '--verify', '--quiet', rev + '^{tree}'],
            capture_output=True, text=True)
        if r.returncode != 0:
            print(f'byte_window_overlaps: unknown revision {rev}',
                  file=sys.stderr)
            return 2
    try:
        ws = collect(read)
    except _Unreadable as error:
        print(f'byte_window_overlaps: {error.path} exists but '
              'is not readable', file=sys.stderr)
        return 2
    if ws is None:
        where = f'at {rev}' if rev else 'in the worktree'
        print(f'byte_window_overlaps: {REG} not readable {where}',
              file=sys.stderr)
        return 2
    ws.sort()
    bad = 0
    a = None
    for b in ws:
        if a is not None and b[0] < a[1]:
            bad = 1
            print(f'{a[2]}@{a[3]} [{a[0]:#x},{a[1]:#x}) overlaps '
                  f'{b[2]}@{b[3]} [{b[0]:#x},{b[1]:#x})')
        if a is None or b[1] > a[1]:
            a = b
    return bad


if __name__ == '__main__':
    sys.exit(main(sys.argv))
