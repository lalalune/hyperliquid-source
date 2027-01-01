#!/usr/bin/env python3
"""Check this packet against node #115. Nothing captured or built is executed.

  verify.py                      manifest, every record, and the generated files
  verify.py --self-test          also the negative controls
  verify.py --rebuild [INDEX...] build the harnesses twice each (w1's rebuild.py), take the FDEs again and compare
  verify.py --built              compare with existing results of frames.py
"""
import argparse
import json
import subprocess
import sys

import frames
import register
from frames import HERE, ROOT, SHARD, W1, Node, blanked, filled, unwind
from match import INDEX
from rebuild import sha


def manifest():
    listed = dict(reversed(line.split('  ')) for line in (HERE / 'MANIFEST.sha256').read_text().splitlines())
    files = {p.name for p in sorted(HERE.iterdir()) if p.is_file() and p.name != 'MANIFEST.sha256'}
    unwind.require(files == set(listed), f'manifest names: {sorted(files ^ set(listed))}')
    for name, digest in listed.items():
        unwind.require(sha((HERE / name).read_bytes()) == digest, f'{name}: digest')


def disjoint(node, rows):
    ends = sorted((r[0], r[0] + len(r[1])) for r in rows)
    unwind.require(all(a[1] <= b[0] for a, b in zip(ends, ends[1:])), 'records overlap')
    unwind.require(all(node.free(a, b) for a, b in ends), 'a record overlaps another shard')


def committed(node):
    rows = register.records()
    disjoint(node, rows)
    for row in rows:
        register.check_record(node, row)
    files, entries = register.outputs(rows)
    for name, value in files.items():
        unwind.require((HERE / name).read_bytes() == register.encoded(value), f'{name} does not reproduce')
    unwind.require((ROOT / SHARD).read_text() == register.shard_text(entries), 'shard does not reproduce')
    index = json.loads((ROOT / INDEX).read_text())
    unwind.require(SHARD in index['shards'], 'shard is not listed')
    for name in register.PINNED:
        unwind.require(index['evidence_sha256'].get(f'{register.PACKET}/{name}') == sha(register.encoded(files[name])), f'{name}: pin')
    return rows, entries


def refused(action):
    try:
        action()
    except (ValueError, IndexError, KeyError):
        return True
    return False


def self_test(node, rows):
    """Every control changes one thing and must be refused."""
    controls = {}

    def check(row):
        return lambda: register.check_record(node, row)

    def flip(blob, at, bit):
        out = bytearray(blob)
        out[at] ^= 1 << bit
        return bytes(out)
    for kind, table in (('no table', False), ('with table', True)):
        address, blob, function, cie, lsda, harness, owner = row = next(r for r in rows if (r[4] is not None) == table)
        bare = blanked(blob, lsda)
        controls[f'{kind}: intact record accepted'] = not refused(check(row))
        controls[f'{kind}: every bit of every byte'] = all(
            refused(check((address, flip(blob, at, bit), *row[2:]))) for at in range(len(blob)) for bit in range(8))
        controls[f'{kind}: compiled bytes without link fields'] = refused(check((address, bare, *row[2:])))
        controls[f'{kind}: function moved by one'] = filled(bare, address, function + 1, cie, lsda) != blob
        controls[f'{kind}: another CIE'] = all(filled(bare, address, function, other, lsda) != blob for other in node.cies if other != cie)
        controls[f'{kind}: address moved by one'] = refused(check((address + 1, *row[1:])))
        controls[f'{kind}: another function'] = refused(check((address, blob, next(r[2] for r in rows if r[2] != function), *row[3:])))
        gone = Node.__new__(Node)
        gone.__dict__.update(node.__dict__, windows={k: v for k, v in node.windows.items() if k != function})
        controls[f'{kind}: function window gone'] = refused(lambda: register.check_record(gone, row))
        if table:
            controls['with table: table moved by one'] = filled(bare, address, function, cie, lsda + 1) != blob
            controls['with table: table not recorded'] = refused(check((*row[:4], None, *row[5:])))
    # E8/E9: a direct call in a bound function reaches an FDE start; one bit in its displacement breaks that.
    for function in sorted(r[2] for r in rows):
        code = node.code(function)
        at = next((i + 1 for i in range(len(code) - 5) if code[i] == 0xe8
                   and function + i + 5 + int.from_bytes(code[i + 1:i + 5], 'little', signed=True) in node.fdes), None)
        if at:
            break
    controls['call to an FDE start accepted'] = node.bad_calls(function, code, [at]) == (1, 0)
    controls['one bit in a call displacement'] = node.bad_calls(function, flip(code, at, 0), [at]) == (1, 1)
    controls['record registered twice'] = refused(lambda: disjoint(node, [rows[0], rows[0]]))
    other = next(a for a, _ in node.taken if a >= node.secs['.eh_frame']['address'])
    controls['record over another shard'] = refused(lambda: disjoint(node, [(other, *rows[0][1:])]))
    for name, ok in controls.items():
        print(f'control {"ok" if ok else "FAILED"}: {name}')
    unwind.require(all(controls.values()), 'a control failed')


def rebuilt(rows, wanted, compile_again):
    wanted = wanted or sorted({r[5] for r in rows})
    if compile_again:
        for script in (W1 / 'rebuild.py', HERE / 'frames.py'):
            subprocess.run([sys.executable, '-B', str(script), *map(str, wanted)], check=True)
    for index in wanted:
        doc = json.loads((frames.RESULTS / f'{index}.json').read_text())
        row = (W1 / 'builds.tsv').read_text().splitlines()[index + 1].split('\t')
        unwind.require((doc['crate'], doc['objects_sha256']) == (row[1], row[4]), f'harness {index}: another build')
        found, mine = {s: (b, c) for s, b, c in doc['found']}, [r for r in rows if r[5] == index]
        for address, blob, function, cie, table, _, _ in mine:
            unwind.require(found.get(function) == (blanked(blob, table).hex(), cie), f'FDE {address:#x}: the rebuild differs')
        print(f'harness {index}: {len(mine)} records reproduced')


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('--self-test', action='store_true')
    ap.add_argument('--rebuild', nargs='*', type=int)
    ap.add_argument('--built', action='store_true')
    args = ap.parse_args()
    manifest()
    node = Node()
    rows, entries = committed(node)
    stale = sum(node.windows[r[2]][1:] != r[6] for r in rows)
    print(f'{len(rows)} records, {sum(len(r[1]) for r in rows)} bytes, {len(entries)} windows equal to node #115; '
          f'{stale} owners changed since registration')
    if args.self_test:
        self_test(node, rows)
    if args.rebuild is not None or args.built:
        rebuilt(rows, args.rebuild, args.rebuild is not None)


if __name__ == '__main__':
    main()
