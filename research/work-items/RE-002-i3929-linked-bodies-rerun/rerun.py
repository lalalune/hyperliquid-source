#!/usr/bin/env python3
"""Repeat the RE-002-node115-integrated-node-linked-bodies measurement on a newer hl-node build.

Uses that packet's linked_bodies.py unchanged (imported, not copied) and keeps its records.json
untouched; this packet's own records.json holds the new run. Code addresses that the original
names 'unresolved' are resolved by resolve.py (inside another FDE, or an FDE-less symbol), and .rodata
constants are compared over their whole extent, unless --original is given (--prefix-constants keeps only
the original 4-byte constant rule).

  rerun.py --run LABEL=ELF [...]   measure built executables, rewrite this packet's records.json
  rerun.py --controls ELF          self-match must lose 0 bodies; with --original it loses some;
                                   flipping one byte of an FDE-less symbol and of an 'inside' host
                                   must lose exactly the bodies that reach them; flipping byte 4 of a
                                   .rodata string must lose its referrers with full constants and
                                   nothing with the 4-byte rule
  rerun.py                         replay this packet's recorded first-party hits on #115 and
                                   print the comparison with the original packet's release run
"""
import argparse
import collections
import importlib.util
import json
from pathlib import Path
import struct
import sys

HERE = Path(__file__).resolve().parent
ORIGINAL = HERE.parent / 'RE-002-node115-integrated-node-linked-bodies'


def load_tool(original=False, constants='full'):
    spec = importlib.util.spec_from_file_location('linked_bodies', ORIGINAL / 'linked_bodies.py')
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    if not original:
        spec = importlib.util.spec_from_file_location('resolve', HERE / 'resolve.py')
        resolve = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(resolve)
        resolve.install(module, constants)
        module.resolve = resolve
    return module


def own_totals(run):
    own = [v for k, v in run['groups'].items() if k.startswith('own/')]
    return {key: sum(v[key] for v in own) for key in
            ('functions', 'bytes', 'masked', 'masked_bytes', 'consistent', 'consistent_bytes')}


def self_lost(lb, one, other=None):
    _, final, skipped, fields = lb.match(one, other or one)
    if skipped:
        raise ValueError(f'{len(skipped)} bodies not decoded: {skipped[0]}')
    return {a for a in one.fdes if a not in final.get(a, ())}, fields


def referrers(lb, one, fields):
    """node -> FDE starts with a masked operand that names it; node is an FDE start or ('fdeless', va)."""
    back = collections.defaultdict(set)
    for a, found in fields.items():
        body = one.body(a)
        for at, end in found:
            name = one.names(a + end + struct.unpack_from('<i', body, at)[0])
            if name[0] in ('function', 'inside'):
                back[name[1]].add(a)
            elif name[0] == 'fdeless':
                back['fdeless', name[2]].add(a)
    return back


def closure(back, node):
    seen, todo = set(), [node]
    while todo:
        for a in back.get(todo.pop(), ()):
            if a not in seen:
                seen.add(a)
                todo.append(a)
    return seen


def flipped(lb, path, va):
    mutant = lb.Elf(path)
    addr, off, _ = mutant.sections[mutant.section_of(va)]
    data = bytearray(mutant.data)
    data[off + va - addr] ^= 0xff
    mutant.data = bytes(data)
    return mutant


def controls(path):
    original = load_tool(original=True)
    lost, _ = self_lost(original, original.Elf(path))
    print(f'control original resolution: {len(lost)} lost (expected > 0 on a build that links C++)')
    lb = load_tool()
    one = lb.Elf(path)
    lost, fields = self_lost(lb, one)
    print(f'control patched self-match: {len(one.fdes)} bodies, {len(lost)} lost')
    failures = int(bool(lost))
    back = referrers(lb, one, fields)
    fdeless = max((k for k in back if isinstance(k, tuple)), key=lambda k: (len(back[k]), -k[1]), default=None)
    inside = collections.Counter()
    for a, found in fields.items():
        for at, end in found:
            name = one.names(a + end + struct.unpack_from('<i', one.body(a), at)[0])
            if name[0] == 'inside':
                inside[name[1]] += 1
    host = max(inside, key=lambda h: (inside[h], -h), default=None)
    for label, node, va in (('fdeless symbol', fdeless, fdeless and fdeless[1]), ('inside host', host, host)):
        if node is None:
            print(f'control {label}: none in this build')
            failures += 1
            continue
        want = closure(back, node) | ({node} if label == 'inside host' else set())
        got, _ = self_lost(lb, one, flipped(lb, path, va))
        ok = got == want and 0 < len(got) < len(one.fdes)
        failures += not ok
        print(f'control flip {label} {va:#x}: {len(got)} lost, {len(want)} expected, '
              f'{"ok" if ok else "MISMATCH"}')
    failures += constant_control(path, back, fields)
    return failures


def constant_control(path, back, fields):
    full = load_tool()
    one = full.Elf(path)
    direct = collections.defaultdict(set)
    for a, found in fields.items():
        body = one.body(a)
        for at, end in found:
            va = a + end + struct.unpack_from('<i', body, at)[0]
            if one.section_of(va) == '.rodata':
                direct[va].add(a)
    usable = [va for va in direct if not any(full.jump_table(one, a, va) for a in direct[va])
              and full.resolve.constant_extent(full, one, va) >= 8 and one.bytes_at(va, 8).isascii()]
    va = max(usable, key=lambda v: (len(direct[v]), -v))
    want = set(direct[va]).union(*(closure(back, a) for a in direct[va]))
    failures = 0
    for label, lb in (('full', full), ('prefix', load_tool(constants='prefix'))):
        got, _ = self_lost(lb, lb.Elf(path), flipped(lb, path, va + 4))
        expect = want if label == 'full' else set()
        failures += got != expect
        print(f'control flip byte 4 of .rodata {va:#x} {one.bytes_at(va, 8)!r} ({len(direct[va])} direct referrers), '
              f'{label} constants: {len(got)} lost, {len(expect)} expected, {"ok" if got == expect else "MISMATCH"}')
    return failures


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('--run', nargs='+', metavar='LABEL=ELF')
    ap.add_argument('--controls', metavar='ELF')
    ap.add_argument('--original', action='store_true', help='use the unpatched resolution of linked_bodies.py')
    ap.add_argument('--prefix-constants', action='store_true', help='resolve.py, but the original 4-byte constant rule')
    args = ap.parse_args()
    if args.controls:
        return controls(args.controls)
    constants = 'prefix' if args.prefix_constants else 'full'
    lb = load_tool(args.original, constants)
    records = HERE / 'records.json'
    if args.run:
        runs = {label: lb.measure(path) for label, path in (item.split('=', 1) for item in args.run)}
        doc = {'schema_version': 2, 'target_sha256': lb.TARGET_SHA256, 'small_below': lb.SMALL,
               'resolution': 'original' if args.original else f'resolve.py, {constants} constants', 'runs': runs}
        records.write_text(json.dumps(doc, indent=1) + '\n')
    doc = json.loads(records.read_text())
    print(f'{lb.check(doc, lb.Elf(lb.TARGET))} recorded first-party body placements replayed on #115')
    before = json.loads((ORIGINAL / 'records.json').read_text())['runs']
    for label, run in doc['runs'].items():
        now, old = own_totals(run), own_totals(before[label]) if label in before else None
        print(label, 'first-party now', now)
        if old:
            print(label, 'first-party in original packet', old)
        hits = {h['symbol'] for h in run['first_party_hits'] if h['consistent_targets']}
        old_hits = {h['symbol'] for h in before.get(label, {}).get('first_party_hits', []) if h['consistent_targets']}
        print(label, 'with references corresponding: gained', sorted(hits - old_hits), 'lost', sorted(old_hits - hits))
        print(label, 'registered first-party windows reached', run['registered_first_party_windows_reached'],
              'of', run['registered_first_party_windows'])
    return 0


if __name__ == '__main__':
    sys.exit(main())
