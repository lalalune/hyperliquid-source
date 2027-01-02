#!/usr/bin/env python3
"""Global allocator of node #115 and of a linked src/hl-node build.

  verify.py              re-derive the #115 side from the pinned executable and check records.json
  verify.py --elf ELF    also check an unstripped build of src/hl-node (CARGO_PROFILE_RELEASE_STRIP=none)
  verify.py --write [--elf ELF]   rewrite records.json
  verify.py --self-test  corrupted copies of the #115 facts must be rejected

#115 side: the .got slots whose RELATIVE addend lands in the jemalloc text run that
RE-002-node115-jemalloc-source-link reproduces from source, the function each one names (from that packet's
and the censuses' registered windows), and the instructions in Rust and C++ text that read each slot.
Build side: the same six slots by .symtab name, and how many of the #115 jemalloc functions have the same
bytes in the build outside RIP-relative and call operands, where a
thread-pointer offset into jemalloc's TLS object counts as equal when it names the same byte of that object. Neither executable is run.
"""
import argparse
import collections
import hashlib
import importlib.util
import json
from pathlib import Path
import struct
import sys

HERE = Path(__file__).resolve().parent
TOOL = HERE.parent / 'RE-002-node115-integrated-node-linked-bodies/linked_bodies.py'
JEMALLOC = (0x6349360, 0x63efd55)       # RE-002-node115-jemalloc-source-link, 1,165 FDEs
TSD_OFFSET, TSD_SIZE = -4264, 2632      # the same packet: #115 thread-pointer offset and size of _rjem_je_tsd_tls
# The calls of `unsafe impl GlobalAlloc for Jemalloc` in tikv-jemallocator 0.6.0 (src/lib.rs):
# alloc: malloc or mallocx; alloc_zeroed: calloc or mallocx; dealloc: sdallocx; realloc: realloc or rallocx.
GLOBAL_ALLOC = {'malloc', 'mallocx', 'calloc', 'sdallocx', 'realloc', 'rallocx'}


def load():
    spec = importlib.util.spec_from_file_location('linked_bodies', TOOL)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def got_slots(elf, low, high):
    return {where: value for where, (kind, value) in elf.slot.items()
            if kind == 'address' and low <= value < high and elf.section_of(where) == '.got'}


def slot_reads(elf, slots, low, high):
    """slot -> number of `call/jmp [rip+slot]` and `mov reg, [rip+slot]` encodings in .text outside [low, high).

    A byte scan: the three encodings with a disp32 that names the slot. Not a disassembly.
    """
    import numpy
    addr, off, size = elf.sections['.text']
    text = numpy.frombuffer(elf.data, dtype=numpy.uint8, count=size, offset=off)
    slots = sorted(slots)
    hits = {slot: [] for slot in slots}
    for shift in range(4):                       # disp32 fields at each alignment
        count = (size - shift) // 4
        value = numpy.frombuffer(elf.data, dtype='<i4', count=count, offset=off + shift)
        for begin in range(0, count, 1 << 18):
            part = value[begin:begin + (1 << 18)]
            end = part + numpy.arange(len(part), dtype=numpy.int64) * 4 + (addr + shift + 4 * begin + 4)
            for i in numpy.nonzero(numpy.isin(end, slots))[0]:
                hits[int(end[i])].append(shift + 4 * (begin + int(i)))
    out = {}
    for slot in slots:
        kinds = collections.Counter()
        for at in hits[slot]:
            if low <= addr + at < high:
                continue
            a, b, c = (int(x) for x in text[at - 3:at])
            if b == 0xff and c in (0x15, 0x25):
                kinds['call' if c == 0x15 else 'jmp'] += 1
            elif a in (0x48, 0x4c) and b == 0x8b and c & 0xc7 == 5:
                kinds['load'] += 1
            else:
                kinds['other'] += 1
        out[slot] = dict(sorted(kinds.items()))
    return out


def tsd_offset(elf):
    """Thread-pointer offset of jemalloc's TLS object, from .symtab and PT_TLS."""
    phoff, = struct.unpack_from('<Q', elf.data, 32)
    size, count = struct.unpack_from('<HH', elf.data, 54)
    tls = [h for h in (struct.unpack_from('<IIQQQQQQ', elf.data, phoff + i * size) for i in range(count)) if h[0] == 7]
    _, off, span = elf.sections['.symtab']
    _, strings, _ = elf.sections['.strtab']
    for at in range(off, off + span, 24):
        name, info, _, _, value, extent = struct.unpack_from('<IBBHQQ', elf.data, at)
        if info & 15 == 6 and elf.cstr(strings + name) == '_rjem_je_tsd_tls' and extent == TSD_SIZE:
            _, _, _, _, _, _, memory, align = tls[0]
            return value - (memory + align - 1) // align * align
    return None


def tls_fields(want, have, delta):
    """Offsets of the 4-byte fields in which `have` names the same place in the TLS object as `want`, when
    those fields are the only differences; else None."""
    if len(want) != len(have):
        return None
    found, at = [], 0
    while at < len(want):
        if want[at] == have[at]:
            at += 1
            continue
        for k in range(max(0, at - 3), min(at, len(want) - 4) + 1):
            a, b = struct.unpack_from('<i', want, k)[0], struct.unpack_from('<i', have, k)[0]
            if TSD_OFFSET <= a < TSD_OFFSET + TSD_SIZE and b - a == delta:
                found.append(k)
                at = k + 4
                break
        else:
            return None
    return found


def short(name):
    return name.split('_rjem_')[-1] if '_rjem_' in name else None


def target_facts(lb, target):
    names = {}
    for row in lb.windows():
        label = row.get('label') or ''
        if '_rjem_' in label and JEMALLOC[0] <= row['start'] < JEMALLOC[1]:
            names.setdefault(row['start'], set()).add(short(label).split()[0].rstrip(')'))
    slots = got_slots(target, *JEMALLOC)
    reads = slot_reads(target, slots, *JEMALLOC)
    api = {}
    for where, value in sorted(slots.items()):
        found = names.get(value, set()) & GLOBAL_ALLOC
        if found:
            if len(found) != 1 or value not in target.fdes:
                raise ValueError(f'{where:#x}: {found}')
            api[found.pop()] = {'slot': hex(where), 'function': hex(value), 'reads': reads[where]}
    if set(api) != GLOBAL_ALLOC:
        raise ValueError(f'#115 slots name {sorted(api)}, tikv-jemallocator needs {sorted(GLOBAL_ALLOC)}')
    fdes = [a for a in target.fdes if JEMALLOC[0] <= a < JEMALLOC[1]]
    return {'global_alloc_slots': dict(sorted(api.items())),
            'other_jemalloc_got_slots': sorted(hex(w) for w in slots if hex(w) not in {v['slot'] for v in api.values()}),
            'jemalloc_fdes': len(fdes), 'jemalloc_fde_bytes': sum(target.fdes[a] for a in fdes)}


def build_facts(lb, target, path):
    from capstone import CS_ARCH_X86, CS_MODE_64, Cs
    md = Cs(CS_ARCH_X86, CS_MODE_64)
    md.detail = True
    ours = lb.Elf(path)
    symbols = ours.symbols()
    slots = {}
    for where, (kind, value) in ours.slot.items():
        name = symbols.get(value, '') if kind == 'address' else ''
        if name.startswith('_rjem_') and name[6:] in GLOBAL_ALLOC and ours.section_of(where) == '.got':
            slots[name[6:]] = where
    jem = [a for a, n in symbols.items() if '_rjem_' in n and a in ours.fdes]
    span = (min(jem), max(jem) + 1) if jem else (0, 0)
    reads = slot_reads(ours, slots.values(), *span)
    by_length = collections.defaultdict(list)
    for a in ours.fdes:
        by_length[ours.fdes[a]].append(a)
    offset = tsd_offset(ours)
    equal = size = tls = 0
    for a in target.fdes:
        if not JEMALLOC[0] <= a < JEMALLOC[1]:
            continue
        code = target.body(a)
        fields = lb.operands(md, code, a)
        want = lb.masked(code, fields)
        near = [lb.masked(ours.body(b), fields) for b in by_length[len(code)]]
        places = [] if want in near else None
        if places is None and offset is not None:
            places = next((p for p in (tls_fields(want, body, offset - TSD_OFFSET) for body in near) if p), None)
        if places is not None:
            equal += 1
            size += len(code)
            tls += len(places)
    return {'sha256': ours.sha256, 'tsd_offset': offset, 'tls_fields': tls,
            'global_alloc_slots': {n: reads[slots[n]] for n in sorted(slots)},
            'jemalloc_functions_equal_outside_operands': equal, 'jemalloc_bytes_equal_outside_operands': size}


def accept(target, build):
    if set(target['global_alloc_slots']) != GLOBAL_ALLOC or target['jemalloc_fdes'] != 1165:
        raise ValueError('#115 facts')
    if any(not row['reads'] or 'other' in row['reads'] for row in target['global_alloc_slots'].values()):
        raise ValueError('a #115 slot has no reader or an unknown one')
    if build is not None:
        if set(build['global_alloc_slots']) != GLOBAL_ALLOC or not all(build['global_alloc_slots'].values()):
            raise ValueError('the build does not route the Rust allocator to _rjem_')
        if build['jemalloc_functions_equal_outside_operands'] != target['jemalloc_fdes']:
            raise ValueError(f"{build['jemalloc_functions_equal_outside_operands']} of {target['jemalloc_fdes']} jemalloc functions")


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('--elf')
    ap.add_argument('--write', action='store_true')
    ap.add_argument('--self-test', action='store_true')
    args = ap.parse_args()
    lb = load()
    target = lb.Elf(lb.TARGET)
    if target.sha256 != lb.TARGET_SHA256 or hashlib.sha256(target.data).hexdigest() != lb.TARGET_SHA256:
        raise ValueError('not the #115 executable')
    facts = target_facts(lb, target)
    build = build_facts(lb, target, args.elf) if args.elf else None
    records = HERE / 'records.json'
    if args.write:
        old = json.loads(records.read_text())['build'] if records.exists() and build is None else build
        records.write_text(json.dumps({'target_sha256': lb.TARGET_SHA256, 'target': facts, 'build': old}, indent=1) + '\n')
    doc = json.loads(records.read_text())
    if doc['target'] != facts or doc['target_sha256'] != lb.TARGET_SHA256:
        raise ValueError('records.json differs from the #115 executable')
    accept(facts, doc['build'])
    if build:
        accept(facts, build)
    for name, row in facts['global_alloc_slots'].items():
        print(f"#115 {name:9} slot {row['slot']} -> {row['function']} reads {row['reads']}")
    print(f"#115 jemalloc functions {facts['jemalloc_fdes']} ({facts['jemalloc_fde_bytes']} bytes)")
    for label, one in (('recorded build', doc['build']), ('this build', build)):
        if one:
            print(f"{label} {one['sha256'][:16]}: slots {one['global_alloc_slots']}, "
                  f"{one['jemalloc_functions_equal_outside_operands']} jemalloc functions "
                  f"({one['jemalloc_bytes_equal_outside_operands']} bytes) equal outside operands; {one['tls_fields']} TLS fields rebased from {TSD_OFFSET} to {one['tsd_offset']}")
    if args.self_test:
        victim = facts['global_alloc_slots']['sdallocx']
        for label, mutate in (
                ('slot redirected out of jemalloc', lambda t: t.slot.__setitem__(int(victim['slot'], 16), ('address', 0x1419300))),
                ('slot turned into an import', lambda t: t.slot.__setitem__(int(victim['slot'], 16), ('import', 'free'))),
                ('two slots exchanged for one function', lambda t: t.slot.__setitem__(
                    int(victim['slot'], 16), ('address', int(facts['global_alloc_slots']['malloc']['function'], 16))))):
            mutant = lb.Elf(lb.TARGET)
            mutate(mutant)
            try:
                target_facts(lb, mutant)
            except ValueError as err:
                print(f'control {label}: rejected ({err})')
            else:
                raise SystemExit(f'control {label}: accepted')
        for label, change in (('build without the allocator', {'global_alloc_slots': {}}),
                              ('build with one jemalloc function missing', {'jemalloc_functions_equal_outside_operands': 1164}),
                              ('build without _rjem_sdallocx', {'global_alloc_slots': {
                                  k: w for k, w in doc['build']['global_alloc_slots'].items() if k != 'sdallocx'}})):
            try:
                accept(facts, {**doc['build'], **change})
            except ValueError as err:
                print(f'control {label}: rejected ({err})')
            else:
                raise SystemExit(f'control {label}: accepted')
        want = bytes(8) + struct.pack('<i', TSD_OFFSET + 16) + bytes(4)
        for label, have, ok in (('TLS field at the same place', TSD_OFFSET + 16 + 408, [8]),
                                ('TLS field one byte off', TSD_OFFSET + 17 + 408, None)):
            if tls_fields(want, bytes(8) + struct.pack('<i', have) + bytes(4), 408) != ok:
                raise SystemExit(f'control {label}: wrong')
            print(f'control {label}: {"accepted" if ok else "rejected"}')
    return 0


if __name__ == '__main__':
    sys.exit(main())
