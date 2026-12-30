"""Compare the nested L1Map entries reached from the deposit and withdrawal trackers."""
import argparse
import io
import json
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import tempfile

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / 'research/work-items/RE-010-i3917-bridge-outstanding-counts'))
from verify import build, calls, digest, load_registry, reject, require, validate, v

RESUME = 0x63f0a50
DEALLOC = 0x64df4a0
PANIC = 0x64df4c0
MEMCMP = 0x64dfb50
ALLOC = 0x64df480
ERROR = 0x64df498
# Destination to caller, end, identifying symbol fragment, ordered outbound fields.
DEPENDENCIES = {
    0x3dce8f0: (0x3cc6eb0, 0x3dceba4, 'SpecFromIter',
                [ERROR, ALLOC, 0x390f3a0, 0x393d320, 0x43bd910, 0x393d320, PANIC,
                 0x393d320, 0x3d8be20, PANIC, 0x393d320, RESUME, PANIC]),
    0x393d320: (0x3cc6eb0, 0x393d473, 'IntoIter',
                [0x390f3a0, 0x393a200, 0x390f3a0, 0x458c6e0, DEALLOC, DEALLOC, 0x38f5ef0, RESUME, PANIC]),
    0x4531f20: (0x3cc6eb0, 0x4532057, 'drop_in_place',
                [DEALLOC, 0x393a200, 0x458c6e0, DEALLOC, 0x4531700, RESUME, PANIC]),
    0x38f5ef0: (0x393d320, 0x38f6030, 'DropGuard',
                [0x390f3a0, 0x393a200, 0x390f3a0, 0x458c6e0, DEALLOC, DEALLOC, RESUME]),
    0x4531700: (0x4531f20, 0x45317cf, 'drop_in_place',
                [0x458c6e0, DEALLOC, 0x393a200, DEALLOC, RESUME]),
}
ENTRIES = {
    0x3cc6eb0: (0x3cc73ca, 0x368dc87,
                [0x3dce8f0, 0x393d320, 0x45544d0, 0x3895fa0, 0x393d320, 0x4531f20,
                 0x4531f20, DEALLOC, 0x35beca0, 0x4531f20, DEALLOC, PANIC, RESUME, RESUME]),
    0x3cc9260: (0x3cc96c8, 0x368dd11,
                [0x3dbe4b0, 0x393a200, 0x45541a0, 0x388f4b0, 0x458c6e0, DEALLOC,
                 0x393a200, MEMCMP, DEALLOC, RESUME, RESUME]),
    0x3cceac0: (0x3ccef28, 0x368b40d,
                [0x3dd7580, 0x393cba0, 0x45541a0, 0x3889740, 0x458cd30, DEALLOC,
                 0x393cba0, MEMCMP, DEALLOC, RESUME, RESUME]),
}


SORT_SLOTS = {0x64e9490: 0x3701370, 0x64e9280: 0x36f2e30, 0x64e9078: 0x36e67e0}
ALLOC_FAILURE = 0x64df490
# Tree collected from the old deque on promotion. Each follows an entry call.
TREES = {
    0x3895fa0: (0x3cc6eb0, 0x3cc7051, 0x38961aa,
                [0x3daf460, ALLOC, 0x3571900, 0x3da55b0, DEALLOC, 0x43629a0,
                 ALLOC_FAILURE, 0x64e9490, 0x38f3b50, PANIC, DEALLOC, RESUME, 0x38f3b50, RESUME, PANIC]),
    0x388f4b0: (0x3cc9260, 0x3cc9410, 0x388f663,
                [0x3dc9540, ALLOC, 0x354cd60, DEALLOC, 0x436da00, ALLOC_FAILURE,
                 0x64e9280, 0x38f2270, PANIC, 0x38f2270, RESUME, PANIC]),
    0x3889740: (0x3cceac0, 0x3ccec70, 0x38898f3,
                [0x3dd0fd0, ALLOC, 0x354e1c0, DEALLOC, 0x436da00, ALLOC_FAILURE,
                 0x64e9078, 0x38f3260, PANIC, 0x38f3260, RESUME, PANIC]),
}
TREE_DROPS = {
    0x3da55b0: (0x3895fa0, 0x3da56e7, '4drop',
                [DEALLOC, 0x393a200, 0x458c6e0, DEALLOC, 0x3d8adb0, RESUME, PANIC]),
    0x3d8adb0: (0x3da55b0, 0x3d8ae7f, 'drop_in_place',
                [0x458c6e0, DEALLOC, 0x393a200, DEALLOC, RESUME]),
}


# Tracker, call site, B-tree step, compact row stride.
COLLECT = {
    0x3db8c30: (0x368d380, 0x368e1ef, 0x37c7af0, 136),
    0x3dbb6b0: (0x368acd0, 0x368b8d6, 0x37c5300, 104),
    0x3dc7f10: (0x368b9d0, 0x368c4d5, 0x37ca060, 48),
    0x3dd7f00: (0x368e2e0, 0x368edd6, 0x37ca060, 48),
}


def collectors(data):
    sections = v.sections(data)
    symbols = v.symbols(data, sections)
    for key, (caller, *_) in COLLECT.items():
        at, = [a for a, (k, _) in symbols.items() if k == f'a{caller:x}']
        edges = calls(v.read(data, sections, at, symbols[at][1]), at)
        (site, address), = [(pc, a) for pc, a in edges.items()
                            if 'SpecFromIter' in symbols.get(a, ('',))[0]]
        yield key, site, address, symbols[address][1]


def resume(elf, read, pc):
    op = read(pc, 6)
    require(op[:2] == b'\xff\x25', 'PLT jump')
    slot = pc + 6 + struct.unpack_from('<i', op, 2)[0]
    table = elf.get_section_by_name('.rela.plt')
    rel, = [r for r in table.iter_relocations() if r['r_offset'] == slot]
    name = elf.get_section(table['sh_link']).get_symbol(rel['r_info_sym']).name
    require(rel['r_info_type'] == 7 and name == '_Unwind_Resume', 'resume binding')
    return slot


UNWRAP = 0x64df830
LOCATIONS = {0x646ebc0: (600, 48), 0x646ec38: (198, 39)}


def ring_paths(data, node, bounds, units, withdrawal):
    """Use the inner promotion in each tracker to select the row and its cleanup calls."""
    ns, ps = v.sections(node), v.sections(data)
    syms = v.symbols(data, ps)
    def node_edges(a):
        return calls(v.read(node, ns, a, bounds[a] - a), a)

    def edges(a, tag):
        return [(pc, h) for pc, h in calls(v.read(data, ps, a, syms[a][1]), a).items()
                if tag in syms.get(h, ('',))[0]]

    parent = 0x368acd0 if withdrawal else 0x368d380
    entry = 0x3cceac0 if withdrawal else 0x3cc9260
    tree = 0x3889740 if withdrawal else 0x388f4b0
    ring = 0x3dd0fd0 if withdrawal else 0x3dc9540
    require(node_edges(parent)[ENTRIES[entry][1]] == entry and
            node_edges(entry)[TREES[tree][1]] == tree, 'inner promotion chain')
    at, = [a for a, (name, _) in syms.items() if name == f'a{parent:x}']
    if units == 2:
        # The entry is inlined into the tracker. The second tree takes the reports.
        promotions = [(pc, h) for pc, h in edges(at, 'BTreeMap') if syms[h][0].endswith('9from_iter')]
        require(len(promotions) >= 2, 'missing trees')
        builder = promotions[1][1]
    else:
        (_, outer), (_, inner) = edges(at, '5entry')
        (_, builder), = [(pc, h) for pc, h in edges(inner, 'BTreeMap') if syms[h][0].endswith('9from_iter')]
    (site2, addr), = edges(builder, 'SpecFromIter')
    site, = [pc for pc, dst in node_edges(tree).items() if dst == ring]
    require('9from_iter' in syms[builder][0] and bounds[ring] == ring + 1109, 'ring parent')
    dq, vec, it, row, pair, guard, a, b, c, d = (
        (0x458cd30, 0x3d8b5c0, 0x3d8c960, 0x452ef20, 0x3d88200,
         0x4533e50, 0x3909890, 0x39114d0, 0x452c990, 0x3d84070) if withdrawal else
        (0x458c6e0, 0x3d8a800, 0x3d8c0b0, 0x452fc60, 0x3d89580,
         0x4533c40, 0x3911120, 0x39094e0, 0x452bfd0, 0x3d82690))
    root = [ERROR, ALLOC, dq, DEALLOC, DEALLOC, vec, it, RESUME, PANIC]
    if units == 2:
        return {ring: (tree, site, site2, addr, 1109, root)}, {}
    require(syms[addr][1] == 649, 'seven-unit control')
    # The 649-byte conversion is not compared. Follow its three cleanup calls.
    outbound = [(pc, h) for pc, h in node_edges(ring).items() if h != RESUME]
    direct = [(pc, h) for pc, h in calls(v.read(data, ps, addr, 649), addr).items() if h in syms]
    require([dst for _, dst in outbound] == [dq, vec, it], 'node cleanup chain')
    roots = {}
    for (pc, dst), (pc2, h), length, links in zip(
            outbound, direct, [294 if withdrawal else 262, 192, 94],
            [[row, row, row, PANIC, row, guard, RESUME, PANIC, PANIC],
             [pair, DEALLOC, pair, DEALLOC, RESUME, PANIC], [dq, DEALLOC, DEALLOC, RESUME]],
            strict=True):
        if dst != dq:
            require(('NoVoter' if withdrawal else 'Address') in syms[h][0]
                    and 'Payload' in syms[h][0], 'wrong vote map type')
        roots[dst] = (ring, pc, pc2, h, length, links)
    deps = {guard: (dq, guard + (116 if withdrawal else 100), 'Dropper', [row, row, RESUME, PANIC])}
    for start, caller, cleanup in [(row, dq, c), (pair, vec, d)]:
        deps[start] = (caller, start+362, 'Votes', [DEALLOC, a, DEALLOC, b, cleanup, RESUME, PANIC])
        deps[cleanup] = (start, cleanup+171, 'L1Map', [DEALLOC, b])
    for step in [a, b]:
        deps[step] = (row, step+938, 'dying_next',
                      [DEALLOC]*4 + [0x646ebc0, UNWRAP, 0x646ec38, UNWRAP])
    return roots, deps


def examine(data, node, bounds, withdrawal=False, library=False, keys=False, units=None):
    ns, ps = v.sections(node), v.sections(data)
    nd, pd = v.dynamic(node, ns), v.dynamic(data, ps)
    syms = v.symbols(data, ps)
    elf = ELFFile(io.BytesIO(data))
    rela = elf.get_section_by_name('.rela.text')
    symtab = elf.get_section(rela['sh_link'])
    rels = list(rela.iter_relocations())

    def target(a, n):
        return v.read(node, ns, a, n)

    def probe(a, n):
        return v.read(data, ps, a, n)

    body = bytearray()
    records = {}
    seen = {}
    if units:
        work, deps = ring_paths(data, node, bounds, units, withdrawal)
        starts = list(work)
    elif keys:
        work = {k: (site, addr) for k, site, addr, _ in collectors(data)}
        starts, deps = list(work), {}
    else:
        parent = 0x368acd0 if withdrawal else 0x368d380
        at, = [a for a, (name, _) in syms.items() if name == f'a{parent:x}']
        tc = calls(target(parent, bounds[parent]-parent), parent)
        pc = calls(probe(at, syms[at][1]), at)
        entries = [(a, b) for a, b in pc.items()
                   if syms.get(b, ('',))[0] == '_ZN4base18L1Map$LT$K$C$V$GT$5entry']
        require(len(entries) == 2, 'probe entries')
        if withdrawal:
            require(syms[entries[1][1]][1] == (918 if library else 1128), 'withdrawal size')
            starts = [0x3cceac0]
            entries = entries[1:]
        else:
            other, = [a for a, (name, _) in syms.items() if name == 'a368acd0']
            default = [syms[b][1] for b in calls(probe(other, syms[other][1]), other).values()
                       if syms.get(b, ('',))[0] == '_ZN4base18L1Map$LT$K$C$V$GT$5entry']
            require(len(default) == 2 and default[1] == 918, 'default withdrawal control')
            print('Default withdrawal inner entry', default[1], 'versus 1128')
            starts = [0x3cc6eb0, 0x3cc9260]
        work = dict(zip(starts, entries, strict=True))
        deps = TREE_DROPS if library else DEPENDENCIES
        if library:
            starts = [key for key, (caller, *_) in TREES.items() if caller in work]
    for start in starts + ([] if withdrawal and not units else list(deps)):
        if units and start in work:
            caller, site, site2, addr, length, targets = work[start]
            end = start + length
            require(bounds[start] == end, 'report conversion extent')
        elif keys:
            caller, site, step, stride = COLLECT[start]
            site2, addr = work[start]
            end = start + 834
            targets = [step, ERROR, ALLOC, step, 0x43bd910, ERROR, DEALLOC, RESUME]
            tc = calls(target(caller, bounds[caller]-caller), caller)
            require(tc[site] == start and bounds[start] == end, 'collection FDE')
            require(int.from_bytes(target(start + 0x5b, 4 if stride > 127 else 1), 'little') == stride,
                    'compact key stride')
        elif start in TREES:
            caller, site, end, targets = TREES[start]
            entry_site, entry = work[caller]
            require(tc[ENTRIES[caller][1]] == caller and pc[entry_site] == entry, 'tracker path')
            tc2 = calls(target(caller, bounds[caller]-caller), caller)
            pc2 = calls(probe(entry, syms[entry][1]), entry)
            (site2, addr), = [(i, a) for i, a in pc2.items()
                              if 'BTreeMap' in syms.get(a, ('',))[0] and syms[a][0].endswith('9from_iter')]
            require(tc2[site] == start and bounds[start] == end, 'promotion and FDE')
        elif start in work:
            site2, addr = work[start]
            end, site, targets = ENTRIES[start]
            caller = parent
        else:
            caller, end, tag, targets = deps[start]
            outer = records[hex(caller)]
            offset = next(r['offset'] for r in outer['relocations'] if r['target_va'] == start)
            addr = seen[start]
            require(tag in syms[addr][0], 'wrong dependency symbol')
            site, site2 = caller + offset - 1, outer['probe'] + offset - 1
            tc = calls(target(caller, outer['end']-caller), caller)
            pc = calls(probe(outer['probe'], outer['end']-caller), outer['probe'])
        if not keys and start not in TREES and not (units and start in work):
            require(tc[site] == start and pc[site2] == addr and bounds[start] == end, 'call and FDE')
        size = end-start
        require(syms[addr][1] == size, 'probe extent')
        source, captured = probe(addr, size), target(start, size)
        rows = []
        fields = [r for r in rels if addr <= r['r_offset'] < addr+size]
        require(len(fields) == len(targets), 'RELA count')
        for r, dst in zip(fields, targets):
            off, kind = r['r_offset']-addr, r['r_info_type']
            sym = symtab.get_symbol(r['r_info_sym'])
            ptr = addr+off+4+struct.unpack_from('<i', source, off)[0]
            row = dict(offset=off, type=kind, addend=r['r_addend'], width=4,
                       probe_va=ptr, target_va=dst, symbol=sym.name)
            if dst in LOCATIONS:
                require(kind == 2 and sym['st_info']['type'] == 'STT_SECTION' and
                        ptr == sym['st_value'] + r['r_addend'] + 4, 'PC32 location')
                path = b'/rustc/59807616e1fa2540724bfbac14d7976d7e4a3860/library/alloc/src/collections/btree/navigate.rs'
                require(target(int(nd[dst], 16), len(path)) == probe(int(pd[ptr], 16), len(path)) == path
                        and target(dst+8, 16) == probe(ptr+8, 16)
                        == struct.pack('<QII', len(path), *LOCATIONS[dst]), 'wrong navigation Location')
                row.update(section=elf.get_section(sym['st_shndx']).name, location=path.decode(),
                           line=LOCATIONS[dst][0], column=LOCATIONS[dst][1])
                rows.append(row)
                continue
            if sym['st_info']['type'] == 'STT_SECTION':
                require(kind == 4 and dst in (0x38f3b50, 0x38f2270, 0x38f3260, 0x3d8a800, 0x3d8c0b0, 0x3d8b5c0, 0x3d8c960)
                        and elf.get_section(sym['st_shndx']).name == '.text'
                        and 'drop_in_place' in syms[ptr][0], 'section call')
                row.update(section='.text', function=syms[ptr][0])
            else:
                require(r['r_addend'] == -4, 'addend')
            binding = (start, dst) if keys and dst == step else dst
            require(seen.setdefault(binding, ptr) == ptr, 'inconsistent helper')
            if dst in (MEMCMP, DEALLOC, PANIC, ALLOC, ERROR, ALLOC_FAILURE, UNWRAP) or dst in SORT_SLOTS:
                require(kind == 9, 'GOTPCREL')
                if dst == MEMCMP:
                    require(nd[dst] == pd[ptr] == sym.name == 'memcmp', 'memcmp')
                else:
                    actual, tag = {**{k: (v, 'driftsort_main') for k, v in SORT_SLOTS.items()},
                                   UNWRAP: (0x1680c10, 'unwrap_failed'),
                                   ALLOC_FAILURE: (0x141e251, 'handle_alloc_error'),
                                   DEALLOC: (0x635de30, 'je_sdallocx'),
                                   ALLOC: (0x6355830, 'je_malloc'),
                                   ERROR: (0x141e264, 'handle_error'),
                                   PANIC: (0x1680cab, 'panic_in_cleanup')}[dst]
                    require(actual in bounds and nd[dst] == hex(actual) and tag in sym.name and
                            int(pd[ptr], 16) == sym['st_value'], 'GOT binding')
                row.update(target_got=nd[dst], probe_got=pd[ptr])
            else:
                require(kind == 4 and source[off-1] == 0xe8, 'PLT32 call')
                if dst == RESUME:
                    require(sym.name == '_Unwind_Resume', 'unwind symbol')
                    row.update(target_slot=resume(ELFFile(io.BytesIO(node)), target, dst),
                               probe_slot=resume(elf, probe, ptr))
                else:
                    require(dst in bounds and ptr == sym['st_value'] + r['r_addend'] + 4 and ptr in syms, 'direct callee')
                    row.update(target_size=bounds[dst]-dst, probe_size=syms[ptr][1])
                    if keys and dst == step:
                        jump = probe(ptr, syms[ptr][1])
                        require(len(jump) == 5 and jump[0] == 0xe9 and
                                syms[ptr][0] == '_ZN4base9tree_next', 'iterator jump')
                        impl = ptr + 5 + struct.unpack_from('<i', jump, 1)[0]
                        require('btree..map..Iter' in syms[impl][0], 'iterator implementation')
                        row.update(adapter=jump.hex(), iterator=impl, iterator_size=syms[impl][1])
                        require(seen.setdefault(dst, impl) == impl, "shared iterator implementation")
                    if keys and dst == 0x43bd910:
                        require('do_reserve_and_handle' in sym.name, 'reserve')
            if dst in TREES:
                # Single-crate control. The missing byte is at the stable sort call.
                sort_calls = [(pc, value) for pc, value in calls(probe(ptr, syms[ptr][1]), ptr).items()
                              if 'driftsort_main' in syms.get(value, ('',))[0]]
                require(len(sort_calls) == 1 and probe(sort_calls[0][0], 1) == b'\xe8',
                        'single-crate direct sort')
            rows.append(row)
        comparison = validate(source, captured, addr, start, rows)
        for i, row in enumerate(rows):
            reject(validate, source, captured, addr, start, rows[:i]+rows[i+1:])
            bad = bytearray(captured)
            bad[row['offset']] ^= 1
            reject(validate, source, bad, addr, start, rows)
        for i in range(size):
            bad = bytearray(source)
            bad[i] ^= 1
            reject(validate, bad, captured, addr, start, rows)
        reject(validate, source[:-1], captured, addr, start, rows)
        records[hex(start)] = dict(start=start, end=end, probe=addr, offset=len(body),
                                   caller=hex(caller), site=hex(site), probe_site=hex(site2),
                                   source_sha256=digest(source), target_sha256=digest(captured),
                                   comparison=comparison, relocations=rows)
        if library:
            records[hex(start)]['cross_crate'] = True
        body.extend(source)
        print(hex(start), size, comparison['raw_equal_bytes'], 'raw equal,',
              len(rows), 'relocations, unmasked differences',
              comparison['non_relocation_difference_offsets'])
    if not keys and not units:
        print('Caller sizes', bounds[parent]-parent, syms[at][1])
    return bytes(body), dict(target_sha256=v.SHA, functions=records)


def validate_layout(left, right, fields):
    masked = {r['offset'] + j for r in fields for j in range(r['width'])}
    return len(left) == len(right) and all(x == y or i in masked
                                           for i, (x, y) in enumerate(zip(left, right)))


def pair(directory, node, bounds):
    baseline = build(directory)
    deposit, records = examine(baseline, node, bounds)
    require([n for *_, n in collectors(baseline)] == [806]*4, 'inline control')
    subprocess.run(['cargo', '+1.95.0', 'rustc', '--release', '--offline', '--locked', '-j4',
                    '--manifest-path', str(directory/'probe/Cargo.toml'),
                    '--target-dir', str(directory/'target'), '--', '-C', 'link-arg=-Wl,--emit-relocs',
                    '-C', 'llvm-args=-inline-threshold=300'], check=True)
    data = (directory/'target/release/signature_pair_probe').read_bytes()
    withdrawal, extra = examine(data, node, bounds, withdrawal=True)
    inner = records['functions']['0x3cc9260']
    other = extra['functions']['0x3cceac0']
    other.update(offset=len(deposit), inline_threshold=300)
    fields = inner['relocations']
    require([r['offset'] for r in fields] == [r['offset'] for r in other['relocations']],
            'inner relocation positions')
    # Same instruction layout, distinct specializations and helper bindings.
    start = inner['offset']
    report = deposit[start:start + inner['end'] - inner['start']]
    require(validate_layout(withdrawal, report, fields),
            'different inner instruction layouts')
    swapped = [dict(a, probe_va=b['probe_va']) for a, b in zip(fields, other['relocations'])]
    target = v.read(node, v.sections(node), other['start'], len(withdrawal))
    reject(validate, withdrawal, target, other['probe'], other['start'], swapped)
    left = [r['target_va'] for r in fields]
    right = [r['target_va'] for r in other['relocations']]
    require([i for i, (a, b) in enumerate(zip(left, right)) if a != b] == [0, 1, 3, 4, 6],
            'distinct target bindings')
    records['functions'].update(extra['functions'])
    bodies = deposit + withdrawal
    # Isolate one codegen change from both entry builds.
    alt = directory/'keys'
    shutil.copytree(directory/'probe', alt/'probe')
    base = alt/'probe/base/src/lib.rs'
    code = base.read_text(encoding="utf-8")
    hint = '    #[inline]\n    fn next('
    require(code.count(hint) == 1, 'Iter::next hint')
    base.write_text(code.replace(hint, '    fn next('), encoding="utf-8")
    subprocess.run(['cargo', '+1.95.0', 'rustc', '--release', '--offline', '--locked', '-j4',
                    '--manifest-path', str(alt/'probe/Cargo.toml'),
                    '--target-dir', str(alt/'target'), '--', '-C', 'link-arg=-Wl,--emit-relocs'],
                   check=True)
    part, more = examine((alt/'target/release/signature_pair_probe').read_bytes(), node, bounds, keys=True)
    for key, row in more['functions'].items():
        row.update(offset=row['offset'] + len(bodies), iterator_inline_hint=False)
        records['functions'][key] = row
    bodies += part
    for units in (2, 7):
        subprocess.run(['cargo', '+1.95.0', 'rustc', '--release', '--offline', '--locked', '-j4',
                        '--manifest-path', str(directory/'probe/Cargo.toml'),
                        '--target-dir', str(directory/'target'), '--', '-C', 'link-arg=-Wl,--emit-relocs',
                        '-C', f'codegen-units={units}'], check=True)
        compiled = (directory/'target/release/signature_pair_probe').read_bytes()
        for wd in (False, True):
            part, more = examine(compiled, node, bounds, withdrawal=wd, units=units)
            for key, row in more['functions'].items():
                require(key not in records['functions'], 'duplicate function')
                row.update(offset=row['offset'] + len(bodies), codegen_units=units)
                records['functions'][key] = row
            bodies += part
    # Keep the same code and Cargo.lock. Move the monomorphizations into the
    # package library so the ThinLTO link can retain GOT calls to stable sort.
    src = directory/'probe/src'
    main = src/'main.rs'
    code = main.read_text(encoding="utf-8").split('#[cfg(test)]')[0]
    require(code.count('fn main()') == 1, 'probe entry point')
    (src/'lib.rs').write_text(code.replace('fn main()', 'pub fn keep()'), encoding="utf-8")
    main.write_text('fn main() { signature_pair_probe::keep(); }\n', encoding="utf-8")
    subprocess.run(['cargo', '+1.95.0', 'rustc', '--bin', 'signature_pair_probe', '--release',
                    '--offline', '--locked', '-j4', '--manifest-path', str(directory/'probe/Cargo.toml'),
                    '--target-dir', str(directory/'target'), '--', '-C', 'link-arg=-Wl,--emit-relocs'],
                   check=True)
    lib = (directory/'target/release/signature_pair_probe').read_bytes()
    for is_withdrawal in (False, True):
        part, more = examine(lib, node, bounds, withdrawal=is_withdrawal, library=True)
        for key, row in more['functions'].items():
            if row['start'] in TREES:
                caller = records['functions'][row['caller']]
                edge, = [r for r in caller['relocations'] if r['target_va'] == row['start']]
                require(edge['probe_size'] + 1 == edge['target_size'], 'single-crate size control')
            row['offset'] += len(bodies)
            records['functions'][key] = row
        bodies += part
    for first, second in [(0x388f4b0, 0x3889740), (0x4531700, 0x3d8adb0), (0x3dc7f10, 0x3dd7f00)]:
        a, b = (records['functions'][hex(key)] for key in (first, second))
        fields = a['relocations']
        size = a['end'] - first
        require(size == b['end'] - second and
                validate_layout(bodies[a['offset']:a['offset'] + size],
                                bodies[b['offset']:b['offset'] + size], fields), 'twin layout')
        same = [r['target_va'] for r in fields] == [r['target_va'] for r in b['relocations']]
        require(same == (first != 0x388f4b0), 'twin destinations')
    for address in (0x3dc9540, 0x3dd0fd0):
        row = records['functions'][hex(address)]
        tree = records['functions'][row['caller']]
        require(tree['relocations'][0]['target_va'] == address and
                tree['relocations'][0]['probe_size'] == 649, 'conversion control')
    return bodies, records


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    node = (ROOT / 'artifacts/node/115/hl-node').read_bytes()
    require(digest(node) == v.SHA, 'wrong node')
    bounds = {f['start']: f['end'] for f in v.eh_frame_records(node, v.sections(node))[1]}
    (ROOT/'work').mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir=ROOT/'work') as tmp:
        first = Path(tmp)/'first'
        result = pair(first, node, bounds)
        src = first/'probe/src'
        shutil.copyfile(HERE/'limits.rs', src/'limits.rs')
        with (src/'lib.rs').open('a') as out:
            out.write('\n#[cfg(test)] mod limits;\n')
        subprocess.run(['cargo', '+1.95.0', 'test', '--lib', '--locked', '--offline', '-j4',
                        '--manifest-path', str(first/'probe/Cargo.toml'),
                        '--target-dir', str(first/'target'), 'limits::'], check=True)
        require(result == pair(Path(tmp)/'second', node, bounds), 'build drift')
    bodies, records = result
    for name, content in [('bodies.bin', bodies), ('records.json', (json.dumps(records, indent=2)+'\n').encode())]:
        if args.write:
            (HERE/name).write_bytes(content)
        require((HERE/name).read_bytes() == content, 'packet drift')
    reg = load_registry(ROOT)
    for start, (end, _, _) in ENTRIES.items():
        hits = [w for w in reg['windows'] if w['target'] == 'node115' and w['start'] < end and start < w['end']]
        if hits or not args.write:
            row, = hits
            require(row['source']['path'] == str((HERE/'bodies.bin').relative_to(ROOT))
                    and row['component'] == 'foundation' and row['start'] == start and row['end'] == end
                    and row['source']['body_sha256'] == records['functions'][hex(start)]['source_sha256'],
                    'wrong registration')
    print('Two identical comparisons. All byte flips, field omissions, redirects and truncations rejected.')


if __name__ == '__main__':
    main()
