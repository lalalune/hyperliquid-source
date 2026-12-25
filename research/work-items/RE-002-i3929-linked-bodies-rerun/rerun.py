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
                                   nothing with the 4-byte rule; flipping the byte after a short
                                   (< 4 byte) constant must lose only the next constant's dependants
                                   with full constants, the short one's too with the 4-byte floor;
                                   flipping a padding byte after a literal must lose its dependants
                                   unless #115's own reference set (here: an injected boundary)
                                   ends the literal before the padding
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


def load_tool(original=False, constants='full', data='relocs', got='compare'):
    spec = importlib.util.spec_from_file_location('linked_bodies', ORIGINAL / 'linked_bodies.py')
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    if not original:
        spec = importlib.util.spec_from_file_location('resolve', HERE / 'resolve.py')
        resolve = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(resolve)
        resolve.install(module, constants, data, got)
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


def referrers(lb, one, fields, got=True):
    """node -> referrers whose comparison depends on it.

    A node is an FDE start, ('fdeless', va), ('object', va) for a .data/.data.rel.ro object or
    ('rodata', va). A referrer is an FDE start with a masked operand that names the node, or an object
    with a relocation slot in its extent that names it. A .rodata constant reached through a .got slot
    counts unless got is False.
    """
    back = collections.defaultdict(set)
    objects = []

    def add(who, va):
        name = one.names(va)
        held = lb.resolve.got_target(one, va)
        if held is not None and one.section_of(held) == '.rodata':
            if got:
                back['rodata', held].add(who)
            return
        if name[0] in ('function', 'inside'):
            back[name[1]].add(who)
        elif name[0] == 'fdeless':
            back['fdeless', name[2]].add(who)
        elif name[0] == 'object':          # name[2] is the object itself, also when va is a .got slot
            if ('object', name[2]) not in back:
                objects.append(name[2])
            back['object', name[2]].add(who)
        elif one.section_of(va) == '.rodata':
            back['rodata', va].add(who)
    for a, found in fields.items():
        body = one.body(a)
        for at, end in found:
            add(a, a + end + struct.unpack_from('<i', body, at)[0])
    resolve = lb.resolve
    while objects:
        va = objects.pop()
        for where in resolve.slots_in(one, va, resolve.data_extent(lb, one, va)):
            _, symbol, addend = resolve.relocations(one)[where]
            if symbol is None:
                add(('object', va), addend)
    return back


def closure(back, node):
    """FDE starts that depend on node, directly or through other FDEs and objects."""
    seen, todo = set(), [node]
    while todo:
        for a in back.get(todo.pop(), ()):
            if a not in seen:
                seen.add(a)
                todo.append(a)
    return {a for a in seen if isinstance(a, int)}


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
    fdeless = max((k for k in back if isinstance(k, tuple) and k[0] == 'fdeless'), key=lambda k: (len(back[k]), -k[1]), default=None)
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
    failures += short_constant_control(path, back, fields)
    failures += padding_control(path, back, fields)
    failures += data_controls(path, back)
    failures += got_controls(path, back, fields)
    return failures


def short_constant_control(path, back, fields):
    """Flip the first byte after a short (n < 4 byte) constant, which is the first byte of the next one.

    With constants='full' only the bodies that depend on a constant whose extent covers the byte may be
    lost (the next constant's); with the 4-byte floor ('full4') the short constant's dependants too.
    """
    full = load_tool()
    one = full.Elf(path)
    resolve = full.resolve
    bounds = resolve.rodata_bounds(full, one)
    direct = collections.defaultdict(set)
    for a, found in fields.items():
        body = one.body(a)
        for at, end in found:
            va = a + end + struct.unpack_from('<i', body, at)[0]
            if one.section_of(va) == '.rodata':
                direct[va].add(a)

    def plain(va):
        return va in direct and not any(full.jump_table(one, a, va) for a in direct[va])
    usable = [(len(direct[u]), -u, v - u) for u, v in zip(bounds, bounds[1:])
              if v - u < 4 and plain(u) and plain(v) and one.bytes_at(u, v - u + 4).isascii()]
    if not usable:
        print('control short constant: none in this build')
        return 1
    _, va, n = max(usable)
    va, x = -va, -va + n

    def covering(floor):
        out = set()
        for i, u in enumerate(bounds[:-1]):
            if u <= x < u + max(floor, min(bounds[i + 1] - u, resolve.CAP)):
                out |= closure(back, ('rodata', u))
        return out
    failures = 0
    for label, floor in (('full', 1), ('full4', 4)):
        lb = load_tool(constants=label)
        got, _ = self_lost(lb, lb.Elf(path), flipped(lb, path, x))
        want = covering(floor)
        ok = got == want and 0 < len(got) < len(one.fdes)
        failures += not ok
        print(f'control flip byte {x:#x} after the {n}-byte constant {va:#x} {one.bytes_at(va, n + 4)!r} '
              f'({len(direct[va])} direct referrers), {label} constants: {len(got)} lost, {len(want)} expected, '
              f'{"ok" if ok else "MISMATCH"}')
    return failures


def padding_control(path, back, fields):
    """Bound a constant by the target's own next reference (constants='full', the padding exception).

    A self-match never uses the exception: both files reference the same addresses. So the control
    picks a referenced ASCII literal u of L >= 5 nonzero-ended bytes followed by at least 2 zero bytes up
    to our next referenced address u + n, flips the last padding byte u + n - 1 in the target copy and
    adds one address to the target's .rodata reference set (code is unchanged, so the rest of the set is
    the file's own):

      no boundary added                  lost = the literal's dependants, every rule
      boundary at u + n - 1 (padding)    full: 0 lost; short (no exception): the literal's dependants
      boundary at u + L - 1 (inside)     full: the literal's dependants (a nonzero byte follows it)
    """
    tools = {mode: load_tool(constants=mode) for mode in ('full', 'short')}
    one = tools['full'].Elf(path)
    resolve = tools['full'].resolve
    bounds = resolve.rodata_bounds(tools['full'], one)
    direct = collections.defaultdict(set)
    for a, found in fields.items():
        body = one.body(a)
        for at, end in found:
            va = a + end + struct.unpack_from('<i', body, at)[0]
            if one.section_of(va) == '.rodata':
                direct[va].add(a)
    usable = []
    for u, v in zip(bounds, bounds[1:]):
        n = v - u
        if u in direct and 7 <= n <= 64 and not any(tools['full'].jump_table(one, a, u) for a in direct[u]):
            b = one.bytes_at(u, n)
            size = len(b.rstrip(b'\0'))
            if size >= 5 and n - size >= 2 and all(32 <= c < 127 for c in b[:size]):
                usable.append((len(direct[u]), -u, n, size))
    if not usable:
        print('control padding: none in this build')
        return 1
    _, u, n, size = max(usable)
    u = -u
    x = u + n - 1
    want = closure(back, ('rodata', u))
    targets = one._operand_targets

    def run(mode, extra):
        lb = tools[mode]
        ours, mutant = lb.Elf(path), flipped(lb, path, x)
        ours._operand_targets = mutant._operand_targets = targets
        if extra is not None:
            mutant._rodata_bounds = sorted(set(lb.resolve.rodata_bounds(lb, mutant)) | {extra})
        got, _ = self_lost(lb, ours, mutant)
        return got
    failures = 0
    print(f'control padding: literal {u:#x} {one.bytes_at(u, n)!r} ({len(direct[u])} direct referrers), '
          f'content {size} bytes, next reference +{n}, flip padding byte {x:#x}')
    for label, mode, extra, expect in (
            ('no boundary added', 'full', None, want),
            ('no boundary added', 'short', None, want),
            (f'target boundary {x:#x} (padding)', 'full', x, set()),
            (f'target boundary {x:#x} (padding)', 'short', x, want),
            (f'target boundary {u + size - 1:#x} (inside the literal)', 'full', u + size - 1, want)):
        got = run(mode, extra)
        ok = got == expect and (not expect or 0 < len(got) < len(one.fdes))
        failures += not ok
        print(f'control padding, {label}, {mode} constants: {len(got)} lost, {len(expect)} expected, '
              f'{"ok" if ok else "MISMATCH"}')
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
    want = closure(back, ('rodata', va))
    failures = 0
    for label, lb in (('full', full), ('prefix', load_tool(constants='prefix'))):
        got, _ = self_lost(lb, lb.Elf(path), flipped(lb, path, va + 4))
        expect = want if label == 'full' else set()
        failures += got != expect
        print(f'control flip byte 4 of .rodata {va:#x} {one.bytes_at(va, 8)!r} ({len(direct[va])} direct referrers), '
              f'{label} constants: {len(got)} lost, {len(expect)} expected, {"ok" if got == expect else "MISMATCH"}')
    return failures


def got_controls(path, back, fields):
    """Flip the first byte of a constant that code reaches through a .got slot, then make one operand that
    names a slot name the slot's destination instead (its masked bytes stay the same).

    With got='compare' the first must lose exactly the constant's dependants, those through the slot
    included, and the second exactly the changed function and its dependants. With got='ignore' the first
    loses only the dependants that do not go through a slot, and the second loses nothing.
    """
    lb = load_tool()
    one = lb.Elf(path)
    without = referrers(lb, one, fields, got=False)
    users = collections.defaultdict(list)
    for a, found in fields.items():
        body = one.body(a)
        for at, end in found:
            slot = a + end + struct.unpack_from('<i', body, at)[0]
            held = lb.resolve.got_target(one, slot)
            if held is not None and one.section_of(held) in ('.rodata',) + lb.resolve.DATA:
                users[held].append((a, at, end))
    constants = [va for va in users if one.section_of(va) == '.rodata']
    objects = [va for va in users if one.section_of(va) != '.rodata']
    print(f'control .got: {sum(len(users[v]) for v in constants)} operands reach {len(constants)} .rodata constants '
          f'and {sum(len(users[v]) for v in objects)} reach {len(objects)} objects through a slot')
    if not constants or not objects:
        print('control .got: a kind is missing in this build')
        return 1
    failures = 0

    def report(label, mode, mutate, expect):
        tool = load_tool(got=mode)
        got, _ = self_lost(tool, tool.Elf(path), mutate(tool))
        ok = got == expect and len(got) < len(one.fdes)
        print(f'control {label}, got {mode}: {len(got)} lost, {len(expect)} expected, {"ok" if ok else "MISMATCH"}')
        return not ok
    held = max(constants, key=lambda v: (len(closure(back, ('rodata', v)) - closure(without, ('rodata', v))), -v))
    for mode, graph in (('compare', back), ('ignore', without)):
        failures += report(f'flip .rodata {held:#x} behind a slot', mode, lambda m: flipped(m, path, held),
                           closure(graph, ('rodata', held)))
    for kind, group in (('.rodata', constants), ('object', objects)):
        va = max(group, key=lambda v: (len(users[v]), -v))
        a, at, end = min(users[va])

        def direct(tool):
            mutant = tool.Elf(path)
            addr, off, _ = mutant.text_like(a)
            data = bytearray(mutant.data)
            struct.pack_into('<i', data, off + a - addr + at, va - a - end)
            mutant.data = bytes(data)
            return mutant
        for mode, expect in (('compare', closure(back, a) | {a}), ('ignore', set())):
            failures += report(f'operand {a + at:#x} names {kind} {va:#x} instead of its slot', mode, direct, expect)
    return failures


def redirected(lb, path, where, addend):
    """A copy of the file whose dynamic relocation at `where` has another addend."""
    mutant = lb.Elf(path)
    data = bytearray(mutant.data)
    for table in ('.rela.dyn', '.rela.plt'):
        _, off, size = mutant.sections[table]
        for at in range(off, off + size, 24):
            if struct.unpack_from('<Q', data, at)[0] == where:
                struct.pack_into('<q', data, at + 16, addend)
                mutant.data = bytes(data)
                return mutant
    raise ValueError(f'no relocation at {where:#x}')


def data_controls(path, back):
    """Change one object byte outside its relocation slots, then redirect one of its function slots.

    With relocation-aware data, the bodies lost must be exactly those that depend on an object whose
    extent covers the change (computed from the reference graph); with the section-only rule, none.
    """
    lb = load_tool()
    one = lb.Elf(path)
    resolve = lb.resolve
    relocs = resolve.relocations(one)
    objects = {k[1] for k in back if isinstance(k, tuple) and k[0] == 'object'}

    def code_referrers(va):
        return sum(isinstance(a, int) for a in back['object', va])

    def covering(at):
        return set().union(*(closure(back, ('object', u)) for u in objects
                             if u <= at < u + resolve.data_extent(lb, one, u)))
    plain, slot = [], []
    for va in objects:
        size = resolve.data_extent(lb, one, va)
        starts = resolve.slots_in(one, va, size)
        masked = {va + k for w in starts for k in range(w - va, w - va + 8)}
        free = [x for x in range(va, va + size) if x not in masked]
        if free:
            plain.append((code_referrers(va), -va, free[0]))
        for w in starts:
            kind, symbol, addend = relocs[w]
            if symbol is None and addend in one.fdes:
                slot.append((code_referrers(va), -va, w, addend))
    failures = 0
    _, va, at = max(plain)
    _, vb, where, callee = max(slot)
    other = next(s for s in sorted(one.fdes) if s > callee and one.fdes[s] != one.fdes[callee])
    for label, change, mutate in (
            (f'flip object byte {at:#x} (object {-va:#x})', at, lambda m: flipped(m, path, at)),
            (f'redirect slot {where:#x} (object {-vb:#x}) {callee:#x} -> {other:#x}', where,
             lambda m: redirected(m, path, where, other))):
        want = covering(change)
        for mode in ('relocs', 'section'):
            tool = load_tool(data=mode)
            got, _ = self_lost(tool, tool.Elf(path), mutate(tool))
            expect = want if mode == 'relocs' else set()
            ok = got == expect and (mode == 'section' or 0 < len(got) < len(one.fdes))
            failures += not ok
            print(f'control {label}, {mode} data: {len(got)} lost, {len(expect)} expected, {"ok" if ok else "MISMATCH"}')
    return failures


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('--run', nargs='+', metavar='LABEL=ELF')
    ap.add_argument('--controls', metavar='ELF')
    ap.add_argument('--original', action='store_true', help='use the unpatched resolution of linked_bodies.py')
    ap.add_argument('--prefix-constants', action='store_true', help='resolve.py, but the original 4-byte constant rule')
    ap.add_argument('--floor4-constants', action='store_true',
                    help='resolve.py, full constants but at least 4 bytes even for a short constant (the rule before round 5)')
    ap.add_argument('--no-pad-constants', action='store_true',
                    help='resolve.py, full constants with the short exception but without the padding one (the round-5 rule)')
    ap.add_argument('--section-data', action='store_true',
                    help='resolve.py, but compare .data/.data.rel.ro references by section only (the original rule)')
    ap.add_argument('--ignore-got', action='store_true',
                    help='resolve.py, but treat a .got slot as its destination and leave a constant behind one uncompared (the rule before round 7)')
    args = ap.parse_args()
    if args.controls:
        return controls(args.controls)
    constants = ('prefix' if args.prefix_constants else 'full4' if args.floor4_constants
                 else 'short' if args.no_pad_constants else 'full')
    data = 'section' if args.section_data else 'relocs'
    got = 'ignore' if args.ignore_got else 'compare'
    lb = load_tool(args.original, constants, data, got)
    records = HERE / 'records.json'
    if args.run:
        runs = {label: lb.measure(path) for label, path in (item.split('=', 1) for item in args.run)}
        doc = {'schema_version': 2, 'target_sha256': lb.TARGET_SHA256, 'small_below': lb.SMALL,
               'resolution': 'original' if args.original else f'resolve.py, {constants} constants, {data} data, {got} .got slots', 'runs': runs}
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
