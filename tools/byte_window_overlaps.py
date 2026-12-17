#!/usr/bin/env python3
"""Print overlapping node115 byte windows across research/byte-windows.json and its shards.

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
def files():
    if rev:
        out = subprocess.run(['git', 'ls-tree', '--name-only', rev, 'research/byte-windows/'], capture_output=True, text=True).stdout.split()
    else:
        import glob; out = sorted(glob.glob('research/byte-windows/*.json'))
    return ['research/byte-windows.json'] + [p for p in out if p.endswith('.json')]
# An unreadable registry must not read as "no overlaps": a mistyped
# revision (or a missing index) previously produced empty output and
# exit 0, the documented clean result.
if rev:
    r = subprocess.run(['git', 'rev-parse', '--verify', '--quiet', rev + '^{tree}'],
                       capture_output=True, text=True)
    if r.returncode != 0:
        print(f'byte_window_overlaps: unknown revision {rev}', file=sys.stderr)
        sys.exit(2)
if read('research/byte-windows.json') is None:
    where = f'at {rev}' if rev else 'in the worktree'
    print(f'byte_window_overlaps: research/byte-windows.json not readable {where}',
          file=sys.stderr)
    sys.exit(2)
ws = []
for p in files():
    t = read(p)
    if not t:
        print(f'byte_window_overlaps: {p} listed but not readable', file=sys.stderr)
        sys.exit(2)
    d = json.loads(t)
    for x in (d.get('windows', []) if isinstance(d, dict) else []):
        if not isinstance(x, dict) or x.get('target') != 'node115': continue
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
