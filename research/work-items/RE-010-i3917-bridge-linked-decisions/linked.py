"""RE-010 #3917. Compare three decisions, their tracker paths and result cleanup."""
import argparse
import io
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
from unittest.mock import patch

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent/'RE-010-i3917-bridge-finalized-flow'))
import integrated
from cleanup import (ROOT, FREE, RESUME, DIS, Image, check_frame, destination, digest,
                     metadata, pc_rela, prepare, reject, relocs, require, resume, v, validate)
from rebuild import unwind, compare_frames


def build(path, drains=False, finalized=False):
    prepare(path)
    integrated.compose_map(path/'base.rs')
    tags = path/'src/tags.rs'
    tags.write_text(tags.read_text().replace('E0([u64; 11])', 'E0([u128; 6])'))
    shutil.copyfile(ROOT/'src/bridge/src/vote_decision.rs', path/'src/decision.rs')
    main = path/'src/main.rs'
    source = main.read_text()
    first = source.index('#[no_mangle]\n#[inline(never)]\nfn a368b9d0')
    source = source[:first] + (HERE/'trackers.rs').read_text() + source[source.index('#[cfg(test)]', first):]
    # Preserve the source coordinates of the earlier failure path.
    source = source.replace('pub struct Signers', '#[derive(Clone, Copy)] pub struct Signers')
    source = source.replace('        key: K,\n        digest: D,', '        key: &K,\n        digest: &D,')
    source = source.replace('Option<(Votes<A, B, V>, D)>', 'Option<(L1Map<A, V>, L1Map<B, V>, D)>')
    source = source.replace('Some((votes, d))', 'Some((votes.first, votes.second, d))')
    source = source.replace('fn main() {', '''fn main() {
    black_box((vote_deposit as *const (), vote_epoch as *const (), vote_withdrawal as *const ()));''')
    source += '\nmod decision;\nmod wrappers {\n' + (HERE/'wrappers.rs').read_text() + '\n}\nuse wrappers::*;\n'
    if finalized:
        old = """record.status = Status::Done(d.clone());
            let votes = votes.clone();
            return Some((votes.first, votes.second, d));"""
        require(source.count(old) == 1 and not drains, 'finalization path')
        source = source.replace(old, """record.status = Status::Done(d);
            let value = match &record.status {
                Status::Done(x) => x.clone(),
                Status::Open => unreachable!(),
            };
            let first = { let m = votes.first.clone(); m };
            let (value, second) = (value, votes.second.clone());
            return Some((first, second, value));""")
    main.write_text(source)
    subprocess.run(['rustc', '+1.95.0', '--crate-type=rlib', '--crate-name=base', '--edition=2024',
                    '-Copt-level=3', '-Coverflow-checks=yes', '-Cembed-bitcode=yes', 'base.rs'],
                   cwd=path, check=True)
    subprocess.run(['cargo', '+1.95.0', 'rustc', '-j4', '--offline', '--locked', '--release',
                    '--bin', 'node115_error_drop', '--', '--extern', 'base=libbase.rlib',
                    '-Clink-arg=-Wl,--emit-relocs', *(['-Ccodegen-units=2'] if drains else []),
                    *(['-Cllvm-args=-memssa-check-limit=40'] if finalized else [])], cwd=path, check=True)
    return (path/'target/release/node115_error_drop').read_bytes()


STATE = {
    0x44d6400: (0x3f0e670, [0x44d65d7, 0x44d660b]),
    0x44d7f10: (0x3f0e920, [0x44d80c1]),
    0x44d7b10: (0x3f0eb10, [0x44d7df5]),
}
PANIC = 0x64df4c0
WRAPPERS = {0x3f0e670: 'vote_deposit', 0x3f0e920: 'vote_epoch', 0x3f0eb10: 'vote_withdrawal'}
# Both replacement and landing-pad calls must agree on the complete result type.
RESULTS = {
    0x368acd0: (0x36d5270, [0x368b7ea, 0x368b9b1]),
    0x368b9d0: (0x36d18e0, [0x368c3be, 0x368c598]),
    0x368c5b0: (0x36d3a40, [0x368d19a, 0x368d366]),
    0x368d380: (0x36d69c0, [0x368e0e9, 0x368e2ca]),
    0x368e2e0: (0x36d3780, [0x368ecd8, 0x368ee99]),
}
TRAILER = [RESUME, PANIC]
EDGES = {
    0x3f0e670: [0x368d380, FREE, 0x3911120, FREE, 0x39094e0, 0x3f1c650] + TRAILER,
    0x3f0e920: [0x368b9d0, FREE, 0x3911120, 0x3909ff0, 0x3f46120] + TRAILER,
    0x3f0eb10: [0x368c5b0, FREE, 0x3911120, 0x3909ff0, 0x3f46120] + TRAILER,
    0x36d5270: [FREE, 0x3909890, FREE, 0x39114d0, 0x36cf740] + TRAILER,
    0x36d3780: [FREE, 0x3909890, FREE, 0x39114d0, 0x36cf740] + TRAILER,
    0x36d18e0: [FREE, 0x3911120, 0x3909ff0, 0x36e1920] + TRAILER,
    0x36d3a40: [FREE, 0x3911120, 0x3909ff0, 0x36e1920] + TRAILER,
    0x36d69c0: [FREE, 0x3911120, FREE, 0x39094e0, 0x36ce010] + TRAILER,
    0x3f1c650: [FREE, 0x39094e0],
    0x36ce010: [FREE, 0x39094e0],
    0x3f46120: [0x3909ff0],
    0x36e1920: [0x3909ff0],
    0x36cf740: [FREE, 0x39114d0],
}
TWINS = {0x36d3780: 0x36d5270, 0x36d3a40: 0x36d18e0,
         0x36ce010: 0x3f1c650, 0x36e1920: 0x3f46120}


DRAINS = (0x3911120, 0x39094e0, 0x3909ff0, 0x3909890, 0x39114d0)
ITERATOR = '_ZN5alloc11collections5btree3map25IntoIter$LT$K$C$V$C$A$GT$10dying_next'
FRONT, ASCEND, UNWRAP = 0x646ebc0, 0x646ec38, 0x64df830
# With two CGUs, the unit-payload tuple shares drop glue with Votes.
VOTES = {
    0x36d18e0: ('_ZN4core3ptr107drop_in_place$LT$node115_error_drop..Votes$LT$base..Digest$C$'
                'node115_error_drop..NoVoter$C$$LP$$RP$$GT$$GT$'),
    0x36d3780: ('_ZN4core3ptr128drop_in_place$LT$node115_error_drop..Votes$LT$base..Digest$C$'
                'node115_error_drop..NoVoter$C$node115_error_drop..Signature$GT$$GT$'),
}


def drop_symbol(va):
    unit, signature = '$LP$$RP$', 'node115_error_drop..Signature'
    payload = 'node115_error_drop..Payload'
    value = signature if va in (0x36d5270, 0x36d3780, 0x36cf740) else unit
    key = 'base..Address' if va in (0x36d69c0, 0x36ce010, 0x3f1c650) else 'node115_error_drop..NoVoter'
    second = 'base..L1Map$LT$%s$C$%s$GT$' % (key, value)
    if va in (0x36d5270, 0x36d3780, 0x36d18e0, 0x36d3a40, 0x36d69c0):
        last = {0x36d5270: payload, 0x36d69c0: payload, 0x36d3a40: 'base..Digest'}.get(va, unit)
        first = 'base..L1Map$LT$base..Digest$C$%s$GT$' % value
        second = '$LP$%s$C$%s$C$%s$RP$' % (first, second, last)
    name = 'drop_in_place$LT$%s$GT$' % second
    return f'_ZN4core3ptr{len(name)}{name}'


def calls(image, va, target):
    size = image.frames[va]['end'] - va
    return [i.address for i in DIS.disasm(image.read(va, size), va)
            if i.mnemonic == 'call' and i.op_str == hex(target)]


def track(node, probe, text, syms, mapping, names):
    rows = []
    for va, (target, sites) in RESULTS.items():
        at, = [a for a, (s, _) in probe.symbols.items() if s == f'a{va:x}']
        mapping[va] = at
        require(calls(node, va, target) == sites, 'node cleanup sites')
        dest, = [a for a, (s, _) in probe.symbols.items()
                 if s == names[target] and calls(probe, at, a)]
        mapping[target] = dest
        links = []
        for p, q in zip(sites, calls(probe, at, dest), strict=True):
            add = pc_rela(text, syms, q+1, dest-q-5, 4)
            links.append(dict(node=p, probe=q, addend=add))
        rows.append(dict(node=va, probe=at, target=target, linked=dest, sites=links))
    return rows


def bind(node, probe, original, elf, text, syms, mapping, pc, source, t):
    require(mapping.setdefault(t, source) == source, 'inconsistent linked destination')
    k, add, idx = text[pc]
    name = syms.get_symbol(idx).name
    info = dict(kind=k, addend=add, symbol=name, target_va=t, probe_va=source, width=4)
    if t in (FRONT, ASCEND):
        pc_rela(text, syms, pc, source-pc-4, 2)
        path = '/rustc/59807616e1fa2540724bfbac14d7976d7e4a3860/library/alloc/src/collections/btree/navigate.rs'
        loc = path + (':600:48' if t == FRONT else ':198:39')
        require(v.meaning(node.data, node.sections, node.dynamic, None, 2, t) == loc
                and v.meaning(probe.data, probe.sections, probe.dynamic, probe.symbols, 2, source) == loc,
                'iterator panic location')
        info.update(location=loc)
    elif t == UNWRAP:
        require(k == 9 and add == -4 and name.endswith('option13unwrap_failed')
                and node.dynamic[t] == '0x1680c10'
                and v.meaning(probe.data, probe.sections, probe.dynamic, probe.symbols, 41, source) == name,
                'iterator panic binding')
    elif t in (FREE, PANIC):
        role, target = ('_rjem_sdallocx', '0x635de30') if t == FREE else ('panic_in_cleanup', '0x1680cab')
        require(k == 9 and add == -4 and name.endswith(role) and node.dynamic[t] == target
                and v.meaning(probe.data, probe.sections, probe.dynamic, probe.symbols, 41, source) == name,
                'GOT binding')
    elif t == RESUME:
        require((k, add, name) == (4, -4, '_Unwind_Resume'), 'unwind relocation')
        resume(original, node.read, t)
        resume(elf, probe.read, source)
    else:
        pc_rela(text, syms, pc, source-pc-4, 4)
        symbol, length = probe.symbols[source]
        if t in RESULTS:
            require(symbol == f'a{t:x}', 'tracker')
        elif t in EDGES:
            require(symbol == drop_symbol(t), 'map drop')
        else:
            require(symbol.endswith('10dying_next'), 'tree drain')
        info.update(helper=symbol, node_size=node.frames[t]['end']-t, probe_size=length)
    return info


def wrapper_controls(node, probe, text, mapping):
    """A successful drain build does not also reproduce the wrappers."""
    controls = []
    for va, name in WRAPPERS.items():
        at, = [p for p, (s, _) in probe.symbols.items() if s == name]
        size = probe.symbols[at][1]
        require(probe.frames[at]['end'] == at+size, 'wrapper FDE')
        length = node.frames[va]['end']-va
        x, y = node.read(va, length), probe.read(at, size)
        require(calls(probe, at, mapping[EDGES[va][0]]), 'wrapper tracker edge')
        record = dict(node=va, probe=at, node_length=length, probe_length=size,
                      target_sha256=digest(x), linked_sha256=digest(y), body=y.hex())
        if size == length:
            require(y != x, 'unexpected raw wrapper match')
            offsets = sorted(k-at for k in text if at <= k < at+size)
            require(all(text[at+off][0] in (4, 9) for off in offsets), 'wrapper relocation kind')
            covered = {k+i for k in offsets for i in range(4)}
            differences = [j for j, (l, r) in enumerate(zip(x, y)) if l != r and j not in covered]
            require(differences, 'unexpected wrapper match')
            record.update(relocation_offsets=offsets, differences=differences)
        controls.append(record)
    return controls


def allocation_sizes(body, leaf):
    """Check immediate size choices at each static release site."""
    code = list(DIS.disasm(body, 0))
    sizes = [i for i in code if i.mnemonic == 'mov' and ', 0x' in i.op_str
             and i.op_str.split(',')[0] in ('r12d', 'eax', 'ebp', 'esi')]
    require([i.op_str for i in sizes] ==
            [s for reg in ('r12d', 'eax', 'ebp', 'eax')
             for s in (f'{reg}, {leaf:#x}', f'esi, {leaf+96:#x}')], 'allocation sizes')
    require([i.op_str for i in code if i.mnemonic == 'cmove'] ==
            ['rsi, r12', 'rsi, rax', 'rsi, rbp', 'rsi, rax'], 'size choices')
    calls = [i for i in code if i.mnemonic == 'call']
    require(len(calls) == 6 and [i.op_str == 'rbx' for i in calls] ==
            [True, False, True, False, False, False], 'register calls')
    return dict(leaf=leaf, internal=leaf+96, moves=[i.address for i in sizes],
                releases=[i.address for i in calls[:4]])


def examine(node, data, drains=False):
    probe = Image(data, False)
    original, elf = ELFFile(io.BytesIO(node.data)), ELFFile(io.BytesIO(data))
    text, syms = relocs(elf, 'text')
    mapping = {}
    names = {t: drop_symbol(t) for t in EDGES if t not in WRAPPERS}
    if drains:
        names.update(VOTES)
        names.update(dict.fromkeys(DRAINS, ITERATOR))
    paths = track(node, probe, text, syms, mapping, names)
    if drains:
        blob = b''
        report = dict(target_sha256=v.SHA, result_calls=paths, records=[])
        report['controls'] = wrapper_controls(node, probe, text, mapping)
        graph = {t: edges for t, edges in EDGES.items()
                 if t not in WRAPPERS and t not in (0x3f1c650, 0x3f46120)}
        graph.update(dict.fromkeys(DRAINS, [FREE]*4 + [FRONT, UNWRAP, ASCEND, UNWRAP]))
    else:
        graph = EDGES
        names.update(WRAPPERS)
        for caller, (va, sites) in STATE.items():
            require(calls(node, caller, va) == sites, 'state caller')
            mapping[va], = [a for a, (s, _) in probe.symbols.items() if s == WRAPPERS[va]]

        # Reuse all eight comparisons with the three new, fully specified tuple names.
        previous = integrated.counterpart

        def symbol(t, old):
            return drop_symbol(t) if t in (0x36d5270, 0x36d18e0, 0x36d3780) else previous(t, old)

        with patch.object(integrated, 'counterpart', symbol):
            blob, report = integrated.examine(node, data)
        report.update(state_calls=STATE, result_calls=paths)
        for row in report['records']:
            for r in row['relocations']:
                t, a = r['target_va'], r['probe_va']
                require(mapping.setdefault(t, a) == a, 'prior binding split')
    layouts = {}
    for va, edges in graph.items():
        at = mapping[va]
        name, size = probe.symbols[at]
        require(name == names[va], 'body name')
        if node.frames[va]['lsda'] is not None:
            left, starts = metadata(node, va, size)
            right, other = metadata(probe, at, size)
            check_frame(left, right)
            require(starts == other, 'instruction boundaries')
        else:
            left = unwind(node.data, node.frames.values(), va, size, True)
            right = unwind(data, probe.frames.values(), at, size, False)
            compare_frames(left, right)
        for key in ('common', 'frame', 'exception'):
            if key in right:
                bad = bytearray.fromhex(right[key])
                bad[-1] ^= 1
                reject(compare_frames, left, dict(right, **{key: bad.hex()}))
        x, y = node.read(va, size), probe.read(at, size)
        offsets = sorted(p-at for p in text if at <= p < at+size)
        fields = []
        layout = bytearray(y)
        for o, t in zip(offsets, edges, strict=True):
            require(destination(x, va, o) == t, 'node destination')
            a = destination(y, at, o)
            field = bind(node, probe, original, elf, text, syms, mapping, at+o, a, t)
            fields.append(dict(offset=o, **field))
            layout[o:o+4] = bytes(4)
        comparison = validate(y, x, at, va, fields)
        for j in range(size):
            bad = bytearray(y)
            bad[j] ^= 1
            reject(validate, bad, x, at, va, fields)
        for j in range(len(fields)):
            reject(validate, y, x, at, va, fields[:j]+fields[j+1:])
            wrong = fields.copy()
            wrong[j] = dict(fields[j], probe_va=fields[j]['probe_va']+1)
            reject(validate, y, x, at, va, wrong)
        reject(validate, y[:-1], x, at, va, fields)
        first = layouts.setdefault((bytes(layout), tuple(offsets), tuple(edges)), va)
        require(first == (TWINS[va] if TWINS.get(va) in graph else va), 'twin class')
        report['records'].append(dict(node=left, probe=right, symbol=name, offset=len(blob),
                                      target_sha256=digest(x), linked_sha256=digest(y),
                                      relocations=fields, comparison=comparison, layout=first))
        if va in DRAINS:
            leaf = (368, 232, 16, 1160, 808)[DRAINS.index(va)]
            sizes = allocation_sizes(x, leaf)
            require(allocation_sizes(y, leaf) == sizes, 'size sites')
            reject(allocation_sizes, y, leaf+8)
            report['records'][-1]['allocation'] = sizes
        blob += y
    require(len({mapping[t] for t in graph}) == len(graph), 'folded copies')
    return blob, report


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--write', action='store_true')
    parser.add_argument('--drains', action='store_true')
    args = parser.parse_args()
    stem = 'drains' if args.drains else 'linked'
    target = (ROOT/'artifacts/node/115/hl-node').read_bytes()
    require(digest(target) == v.SHA, 'target digest')
    node = Image(target, True)
    print('RE-010 #3917 Linux x86-64 node #115', v.SHA)
    with tempfile.TemporaryDirectory(dir=ROOT/'work') as directory:
        first, second = [examine(node, build(Path(directory)/run, args.drains), args.drains) for run in ('a', 'b')]
    require(first == second, 'build drift')
    blob, report = first
    for suffix, data in [('bin', blob), ('json', (json.dumps(report, indent=1)+'\n').encode())]:
        path = HERE/(stem+'.'+suffix)
        if args.write:
            path.write_bytes(data)
        require(path.read_bytes() == data, 'comparison drift')
    if args.drains:
        print('Two identical comparisons, ten result drops, five tree iterators.')
    else:
        print('Two identical comparisons, four state calls, ten result drops, six inserts, five tag 155 paths.')
    for row in report['records']:
        c = row['comparison']
        print(hex(row['node']['start']), c['raw_equal_bytes'], '/', c['bytes'], 'raw,',
              c['non_relocation_bytes'], 'equal outside', len(row['relocations']), 'RELA')
    print('Rejected', len(blob), 'single byte changes,',
          sum(len(r['relocations']) for r in report['records']), 'omissions and',
          len(report['records']), 'truncations.')


if __name__ == '__main__':
    main()
