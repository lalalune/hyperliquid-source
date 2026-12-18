#!/usr/bin/env python3
"""Print overlapping node115 windows across code shards and research/data-windows.json.

Usage: python3 tools/byte_window_overlaps.py [GIT_REV]
Run from the repository root. With no argument it reads the worktree; with a
revision it reads that commit. Empty output means no two node115 windows overlap.
Exit status is 1 when an overlap is printed.
"""
import json, subprocess, sys
rev = sys.argv[1] if len(sys.argv) > 1 else None
def read(path):
    if rev:
        r = subprocess.run(['git', 'show', f'{rev}:{path}'], capture_output=True, text=True)
        return r.stdout if r.returncode == 0 else None
    try: return open(path).read()
    except OSError: return None
def malformed(path, what):
    print(f'byte_window_overlaps: {path} {what}', file=sys.stderr)
    sys.exit(2)
def files(index):
    # The index's "shards" list is the registry: every other tool
    # (byte_windows_io, vaults_registry_i3925, registry_loss) reads
    # exactly those files. Globbing the shard directory instead
    # counts stale shard files the index no longer lists (false
    # overlaps) and misses a listed shard outside that directory.
    # A registry whose shape is not the documented one (a dict
    # index, a list of shard paths, lists of window records) is
    # malformed, never a clean report: reading a dict "windows"
    # value as its keys, or a string "shards" value as single
    # characters, silently dropped every window it held.
    if not isinstance(index, dict):
        malformed('research/byte-windows.json', 'index is not an object')
    shards = index.get('shards', [])
    if not isinstance(shards, list) or not all(
            isinstance(shard, str) for shard in shards):
        malformed('research/byte-windows.json',
                  '"shards" is not a list of paths')
    seen = {'research/byte-windows.json'}
    out = ['research/byte-windows.json']
    for shard in shards:
        if shard not in seen:
            seen.add(shard)
            out.append(shard)
    return out
# An unreadable registry must not read as "no overlaps": a mistyped
# revision (or a missing index) previously produced empty output and
# exit 0, the documented clean result.
if rev:
    r = subprocess.run(['git', 'rev-parse', '--verify', '--quiet', rev + '^{tree}'],
                       capture_output=True, text=True)
    if r.returncode != 0:
        print(f'byte_window_overlaps: unknown revision {rev}', file=sys.stderr)
        sys.exit(2)
index_text = read('research/byte-windows.json')
if index_text is None:
    where = f'at {rev}' if rev else 'in the worktree'
    print(f'byte_window_overlaps: research/byte-windows.json not readable {where}',
          file=sys.stderr)
    sys.exit(2)
ws = []
paths = files(json.loads(index_text))
data_registry = 'research/data-windows.json'
if read(data_registry) is not None:
    paths.append(data_registry)
for p in paths:
    t = read(p)
    if not t:
        print(f'byte_window_overlaps: {p} listed but not readable', file=sys.stderr)
        sys.exit(2)
    d = json.loads(t)
    if not isinstance(d, dict):
        malformed(p, 'registry is not an object')
    records = d.get('windows', [])
    if not isinstance(records, list):
        malformed(p, '"windows" is not a list of records')
    records = list(records)
    data_windows = d.get('data_windows', [])
    if not isinstance(data_windows, list):
        malformed(p, '"data_windows" is not a list of records')
    for x in data_windows:
        if isinstance(x, dict):
            x = {**x, 'start': x.get('address'),
                 'end': x.get('address', 0) + x.get('size', 0)
                 if type(x.get('address')) is int and type(x.get('size')) is int else None}
        records.append(x)
    for x in records:
        if not isinstance(x, dict):
            malformed(p, 'window record is not an object')
        if x.get('target') != 'node115': continue
        if 'id' not in x:
            malformed(p, 'node115 window record has no id')
        start, end = x.get('start'), x.get('end')
        # An inverted or empty window (end <= start) can never
        # overlap anything in the sweep below, so it read as a
        # clean report while hiding whatever it was meant to cover.
        # A malformed window is an error, never a clean result.
        if type(start) is not int or type(end) is not int or end <= start:
            print(f"byte_window_overlaps: {p} window {x.get('id')!r} "
                  f"has malformed range [{start!r}, {end!r})", file=sys.stderr)
            sys.exit(2)
        ws.append((start, end, x['id'], p))
ws.sort()
bad = 0
a = None
for b in ws:
    if a is not None and b[0] < a[1]:
        bad = 1
        print(f'{a[2]}@{a[3]} [{a[0]:#x},{a[1]:#x}) overlaps {b[2]}@{b[3]} [{b[0]:#x},{b[1]:#x})')
    if a is None or b[1] > a[1]:
        a = b
sys.exit(bad)
