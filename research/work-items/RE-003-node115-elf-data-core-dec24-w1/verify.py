#!/usr/bin/env python3
"""Check this packet. Without options: manifest, records, shard and pins against node #115.

  --self-test            also run the negative controls (one-bit edits and wrong bindings must be refused)
  --rebuild [INDEX...]   also build the harnesses twice with empty CARGO_HOMEs and compare every record; WORKERS
                         (default 2) harnesses run side by side, each build with JOBS (default 3) compiler jobs. With
                         indexes only those harnesses.
  --built                compare every record with the results that an earlier rebuild.py run left, without building
"""
import argparse
from concurrent.futures import ThreadPoolExecutor
import json
import os
import subprocess
import sys

import rebuild
import register
from match import HERE, INDEX, ROOT, SHARD, Node, unwind
from rebuild import sha


def manifest():
    listed = {}
    assert sorted(line.split(None, 1)[1].strip().lstrip("*").removeprefix("./") for line in (HERE / "MANIFEST.sha256").read_text(encoding="utf-8").split("\n") if line.strip() and not line.strip().startswith("#")) == ['README.md', 'builds.tsv', 'data.bin', 'harnesses.tsv', 'links.json', 'match.py', 'offline.log', 'rebuild.py', 'records.tsv', 'register.py', 'summary.json', 'verify.py']
    for line in (HERE / 'MANIFEST.sha256').read_text().splitlines():
        digest, name = line.split('  ')
        listed[name] = digest
    files = {p.name for p in HERE.iterdir() if p.is_file() and p.name != 'MANIFEST.sha256'}
    unwind.require(files == set(listed), f'manifest names: {sorted(files ^ set(listed))}')
    for name, digest in listed.items():
        unwind.require(sha((HERE / name).read_bytes()) == digest, f'{name}: digest')


def disjoint(node, rows):
    ends = sorted((r[0], r[0] + len(r[2])) for r in rows)
    unwind.require(all(a[1] <= b[0] for a, b in zip(ends, ends[1:])), 'records overlap')
    unwind.require(all(node.free(a, b) for a, b in ends), 'a record overlaps another shard')


def committed(node):
    rows = register.records()
    disjoint(node, rows)
    for row in rows:
        register.check_record(node, row)
    files, entries = register.outputs(node, rows)
    for name, value in files.items():
        unwind.require((HERE / name).read_bytes() == register.encoded(value), f'{name} does not reproduce')
    unwind.require((ROOT / SHARD).read_text() == register.shard_text(entries), 'shard does not reproduce')
    index = json.loads((ROOT / INDEX).read_text())
    unwind.require(SHARD in index['shards'], 'shard is not listed')
    for name in register.PINNED:
        unwind.require(index['evidence_sha256'].get(f'{register.PACKET}/{name}') == sha(register.encoded(files[name])),
                       f'{name}: pin')
    copies = rebuild.vendored()
    for crate, _ in rebuild.harnesses():
        if crate.endswith('.rs'):
            continue  # rustc alone, no dependencies
        for package in rebuild.registry(crate):  # built from the vendored copy, see rebuild.mirror
            unwind.require(package in copies, f'{crate}: registry dependency {package}')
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
    for kind in sorted({r[1] for r in rows}):
        address, _, blob, function, field, harness, owner, detail = row = \
            max((r for r in rows if r[1] == kind), key=lambda r: len(r[2]) if len(r[2]) < 4096 else 0)
        controls[f'{kind}: intact record accepted'] = not refused(check(row))
        controls[f'{kind}: every byte, one bit'] = all(
            refused(check((address, kind, flip(blob, at, at % 8), *row[3:]))) for at in range(len(blob)))
        controls[f'{kind}: address moved by one'] = refused(check((address + 1, kind, blob, *row[3:])))
        gone = Node.__new__(Node)
        gone.__dict__.update(node.__dict__, windows={k: v for k, v in node.windows.items() if k != function})
        controls[f'{kind}: function window gone'] = refused(lambda: register.check_record(gone, row))
        if kind == 'lsda':
            other = next(r for r in rows if r[1] == kind and r[3] != function)
            controls['lsda: table of another function'] = refused(check((address, kind, blob, other[3], *row[4:])))
            controls['lsda: one byte short'] = refused(check((address, kind, blob[:-1], *row[3:])))
        if kind == 'jump':
            start, cases = detail[0]
            controls['jump: one bit in each case offset'] = all(
                refused(check((*row[:7], ((start, (*cases[:i], c ^ 1, *cases[i + 1:])), *detail[1:]))))
                for i, c in enumerate(cases))
            several = max((r for r in rows if r[1] == kind), key=lambda r: len(r[7]))
            shifted = tuple((s, tuple(c - s for c in cs)) for s, cs in several[7])
            joined = ((0, tuple(c + s for s, cs in several[7] for c in cs)),)
            controls['jump: several tables accepted'] = not refused(check(several))
            controls['jump: cells relative to the section start'] = refused(check((*several[:7], shifted)))
            controls['jump: several tables recorded as one'] = refused(check((*several[:7], joined)))
            controls['jump: reference field moved by one'] = refused(check((*row[:4], field + 1, *row[5:])))
        if kind == 'section' and any(r[1] == kind and r[7] for r in rows):
            slot = next(r for r in rows if r[1] == kind and r[7])
            at, to = slot[7][0]
            controls['section: intact pointer record accepted'] = not refused(check(slot))
            controls['section: one bit in a slot target'] = refused(check((*slot[:7], ((at, to ^ 1), *slot[7][1:]))))
            controls['section: slot not recorded'] = refused(check((*slot[:7], slot[7][1:])))
    # E8/E9: a direct call in a bound function reaches an FDE start; one bit in its displacement breaks that.
    for function in sorted({r[3] for r in rows}):
        code = node.code(function)
        at = next((i + 1 for i in range(len(code) - 5) if code[i] == 0xe8
                   and function + i + 5 + int.from_bytes(code[i + 1:i + 5], 'little', signed=True) in node.fdes), None)
        if at:
            break
    controls['call to an FDE start accepted'] = node.bad_calls(function, code, [at]) == (1, 0)
    controls['one bit in a call displacement'] = node.bad_calls(function, flip(code, at, 0), [at]) == (1, 1)
    first = rows[0]
    controls['record registered twice'] = refused(lambda: disjoint(node, [first, first]))
    controls['record over another shard'] = refused(lambda: disjoint(node, [(node.taken[0][0], *first[1:])]))
    for name, ok in controls.items():
        print(f'control {"ok" if ok else "FAILED"}: {name}')
    unwind.require(all(controls.values()), 'a control failed')


def rebuilt(rows, wanted, compile_again):
    wanted = wanted or list(range(len(rebuild.harnesses())))

    def one(index):
        run = subprocess.run([sys.executable, '-B', str(HERE / 'rebuild.py'), str(index)], capture_output=True, text=True)
        unwind.require(run.returncode == 0, run.stderr[-800:])
        return run.stdout.strip()
    if compile_again:
        with ThreadPoolExecutor(int(os.environ.get('WORKERS', '2'))) as pool:
            for line in pool.map(one, wanted):
                print(line, flush=True)
    for index in wanted:
        doc = json.loads((rebuild.WORK / f'{index}.json').read_text())
        unwind.require((doc['crate'], doc['units']) == rebuild.harnesses()[index], f'harness {index}: another build')
        found = {(a, k): (bytes.fromhex(b), f, p, json.dumps(x)) for a, k, b, f, p, x in doc['found']}
        mine = [r for r in rows if r[5] == index]
        for address, kind, blob, function, field, _, _, detail in mine:
            unwind.require(found.get((address, kind)) == (blob, function, field, json.dumps(detail)),
                           f'{kind} {address:#x}: the rebuild differs')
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
    stale = sum(node.windows[r[3]][1:] != r[6] for r in rows)
    print(f'{len(rows)} records, {sum(len(r[2]) for r in rows)} bytes, {len(entries)} windows equal to node #115; '
          f'{stale} owners changed since registration')
    if args.self_test:
        self_test(node, rows)
    if args.rebuild is not None or args.built:
        rebuilt(rows, args.rebuild, args.rebuild is not None)


if __name__ == '__main__':
    main()
