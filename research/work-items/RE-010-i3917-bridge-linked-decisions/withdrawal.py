"""RE-010 #3917. One linked build for every direct withdrawal tracker callee."""
import argparse
import io
import json
from pathlib import Path
import subprocess
import sys
import tempfile

from elftools.elf.elffile import ELFFile

import finalized
from linked import (HERE, ROOT, Image, RESUME, build, destination, digest, pc_rela,
                    reject, relocs, require, resume, v, validate)
import cleanup
from replay import checked

sys.path.insert(0, str(HERE.parent/'RE-010-i3917-bridge-event-vacancy'))
from insert import GOT, MESSAGES, location

MESSAGES = {**MESSAGES, 0x797d20: b'attempted to instantiate uninhabited type `hard_quorum_policy::NoVoter`'}
SLOTS = {**GOT, 0x64e1f18: ('panic_nounwind', 0x1680c90),
         0x64df580: ('_rjem_rallocx', 0x635a790), 0x64df588: ('_rjem_realloc', 0x635a7a0),
         0x64df590: ('_rjem_mallocx', 0x63577f0), 0x64dfb50: ('memcmp', None), 0x64df498: ('handle_error', 0x141e264),
         0x64df520: ('panic_const_add_overflow', 0x1681da0),
         0x64df848: ('panic_const_sub_overflow', 0x1681e40)}
ENTRY_LOCATION = 0x647dc88
QUORUM = 0x36872c0
INSERTIONS = {0x3f161e0: (0x370e7d0, 0x34e97b0), 0x3f17320: (0x3706fb0, 0x34d0c80),
              0x3cdf6b0: (0x370a420, 0x34d63e0)}
ROLES = {
    'tree_next': (0x37c5300, 0x37c8780, 0x37c9b00),
    'search_tree': (0x35bd570,),
    'binary_search_by': (0x4552770, 0x4557cc0, 0x455b110),
    'from_iter': (0x3db4bb0, 0x3dc25e0, 0x3dc54a0, 0x388d4b0, 0x38930b0, 0x388cc70, 0x451d640),
    'insert_entry': tuple(pair[0] for pair in INSERTIONS.values()),
    'insert_recursing': tuple(pair[1] for pair in INSERTIONS.values()),
    'insert_mut': (0x454a430, 0x45483d0, 0x454ab30),
    'drop_in_place': (0x4531b70, 0x38ec240, 0x38ebc30, 0x36e1920, 0x34a4480, 0x34a5c20,
                      0x34a6ad0, 0x36d18e0, 0x36d42f0, 0x3d8b9d0, 0x38f5cc0, 0x4530f10,
                      0x3d8a010, 0x452dd80, 0x4533ad0, 0x34aedf0, 0x3d86810, 0x4536a60,
                      0x3d8a730, 0x3d968f0),
    'finish_grow': (0x43bd550,), '4drop': (0x393ed40, 0x393b100, 0x4590880, 0x392ffe0, 0x3935fe0, 0x3da3970),
    'dying_next': (0x3911120, 0x3909ff0, 0x3909890, 0x39061a0),
    'clone_subtree': (0x391e790, 0x391ca70),
    'has_quorum': (0x36c7f70,), 'into_kv': (0x34affe0,), 'do_reserve_and_handle': (0x43bd910,),
}
HELPERS = {t: name for name, group in ROLES.items() for t in group}


def compile_candidate(path):
    before = build(path, finalized=True)
    main = path/'src/main.rs'
    source = main.read_text(encoding="utf-8")
    for side in ('first', 'second'):
        old = f'self.{side}.iter().map(|(k, _)| k.clone()).collect()'
        require(source.count(old) == 1, 'key projection')
        source = source.replace(old, f'key_set(&self.{side})')
    main.write_text(source+'\n'+(HERE.parent/'RE-010-i3917-bridge-voter-vectors/project.rs').read_text(encoding="utf-8"), encoding="utf-8")
    base = path/'base.rs'
    source = base.read_text(encoding="utf-8")
    old = '&mut map.get_mut(idx).expect("Out of bounds access").1'
    require(source.count(old) == 1, 'occupied access')
    base.write_text(source.replace(old, 'Self::row_mut(map, idx)'), encoding="utf-8")
    subprocess.run(['rustc', '+1.95.0', '--edition=2024', '--crate-type=rlib', '--crate-name=base',
                    '-Copt-level=3', '-Coverflow-checks=yes', '-Cembed-bitcode=yes', 'base.rs'],
                   cwd=path, check=True)
    subprocess.run(['cargo', '+1.95.0', 'rustc', '-j4', '--offline', '--locked', '--release',
                    '--bin', 'node115_error_drop', '--', '--extern', 'base=libbase.rlib',
                    '-Clink-arg=-Wl,--emit-relocs', '-Cllvm-args=-memssa-check-limit=40'],
                   cwd=path, check=True)
    return before, (path/'target/release/node115_error_drop').read_bytes()


def bind(n, p, text, syms, links, pc, t, a):
    require(links.setdefault(t, a) == a, f'split destination {t:#x}')
    k, add, idx = text[pc]
    sym = syms.get_symbol(idx)
    row = dict(width=4, kind=k, addend=add, symbol=sym.name, target_va=t, probe_va=a)
    if t in SLOTS:
        role, fn = SLOTS[t]
        require((k, add) == (9, -4) and role in sym.name, f'GOT {sym.name}')
        if fn is None:
            require(n.dynamic[t] == p.dynamic[a] == sym.name == role, 'import')
        else:
            require(n.dynamic[t] == hex(fn) and fn in n.frames and
                    int(p.dynamic[a], 16) == sym['st_value'], 'GOT destination')
            row.update(node_function=fn, probe_function=sym['st_value'])
    elif t == RESUME:
        require((k, add, sym.name) == (4, -4, '_Unwind_Resume'), 'PLT32')
        row.update(node_slot=resume(ELFFile(io.BytesIO(n.data)), n.read, t),
                   probe_slot=resume(ELFFile(io.BytesIO(p.data)), p.read, a))
    elif t in HELPERS:
        pc_rela(text, syms, pc, a-pc-4, 4)
        name, size = p.symbols[a]
        require(HELPERS[t] in name and p.frames[a]['end'] == a+size, 'direct helper')
        row.update(helper=name, node_size=n.frames[t]['end']-t, probe_size=size)
    else:
        pc_rela(text, syms, pc, a-pc-4, 2)
        if t in MESSAGES:
            msg = MESSAGES[t]
            require(n.read(t, len(msg)) == p.read(a, len(msg)) == msg, 'literal')
            row.update(message=msg.decode())
        else:
            x, y = location(n, t), location(p, a)
            if t == ENTRY_LOCATION:
                require((x, y) == ('base/src/l1_map/entry.rs:64:17', 'base.rs:163:17'), 'map site')
            else:
                require(x == y and '/library/' in x, 'rustc site')
            row.update(node_location=x, probe_location=y)
    return row


def compare(n, p, text, syms, links, t):
    a = links[t]
    name, size = p.symbols[a]
    require(n.frames[t]['end'] == t+size and p.frames[a]['end'] == a+size, 'extent')
    x, y = n.read(t, size), p.read(a, size)
    offsets = sorted(k-a for k in text if a <= k < a+size)
    fields = []
    for o in offsets:
        row = bind(n, p, text, syms, links, a+o, destination(x, t, o), destination(y, a, o))
        fields.append(dict(offset=o, **row))

    def check(body, refs):
        require([r['offset'] for r in refs] == offsets, 'RELA inventory')
        return validate(body, x, a, t, refs)

    result = check(y, fields)
    reject(check, y[:-1], fields)
    for o in {0, size//2, size-1, *offsets}:
        bad = bytearray(y)
        bad[o] ^= 1
        reject(check, bad, fields)
    for j, r in enumerate(fields):
        reject(check, y, fields[:j]+fields[j+1:])
        for key in ('target_va', 'probe_va'):
            bad = fields.copy()
            bad[j] = dict(r, **{key: r[key]+1})
            reject(check, y, bad)
    left, right = n.extract(t, size, fields), p.extract(a, size, fields)
    for key in ['common', 'frame'] + (['table'] if left['lsda'] else []):
        u, w = [checked(r, key, bytes.fromhex(r[key])) for r in (left, right)]
        require(u == w, 'unwind '+key)
    return y, dict(node=left, probe=right, symbol=name, target_sha256=digest(x),
                   linked_sha256=digest(y), relocations=fields, comparison=result)


def examine(node, before, data):
    control, ref = finalized.examine(node, before)
    require(control == (HERE/'finalized.bin').read_bytes(), 'baseline drift')
    old = Image(before, False)
    original = {r['target_va']: r['probe_va'] for r in ref['relocations']}
    q = original[QUORUM]
    size = node.frames[QUORUM]['end']-QUORUM
    require(old.symbols[q][1] == size, 'control quorum')
    rel, _ = relocs(ELFFile(io.BytesIO(before)), 'text')
    mask = sorted(k-q for k in rel if q <= k < q+size)
    x, y = node.read(QUORUM, size), old.read(q, size)
    diff = [i for i in range(size) if x[i] != y[i] and not any(o <= i < o+4 for o in mask)]
    require(len(diff) == 9, 'control differences')
    sites = {}
    for t in INSERTIONS:
        a = original[t]
        length = old.symbols[a][1]
        o, = [k-a for k in rel if a <= k < a+length and
              destination(node.read(t, length), t, k-a) == ENTRY_LOCATION]
        sites[hex(t)] = location(old, destination(old.read(a, length), a, o))
    require(list(sites.values()) == ['base.rs:175:63']*2+['base.rs:163:17'], 'control sites')

    caller, record = finalized.examine(node, data)
    p = Image(data, False)
    text, syms = relocs(ELFFile(io.BytesIO(data)), 'text')
    links = {r['target_va']: r['probe_va'] for r in record['relocations']}
    direct = [t for t in links if t in node.frames and t != RESUME]
    require(len(direct) == 20 and len(set(links[t] for t in direct)) == 20, 'direct set')
    blob, report = cleanup.inspect(node, data)
    rows = report['records']
    for r in rows:
        for t, a in [(r['node']['start'], r['probe']['start'])] + [
                (f['target_va'], f['probe_va']) for f in r['relocations']]:
            require(links.setdefault(t, a) == a, 'cleanup link')
    for t in [k for k in direct if k != cleanup.OUTER] + [k for pair in INSERTIONS.values() for k in pair]:
        code, row = compare(node, p, text, syms, links, t)
        rows.append(dict(row, offset=len(blob)))
        blob += code
    by_va = {r['node']['start']: r for r in rows}
    for start, (vacant, recurse) in INSERTIONS.items():
        for parent, child in [(start, vacant), (vacant, recurse)]:
            require(sum(f['target_va'] == child for f in by_va[parent]['relocations']) == 1,
                    'insertion path')
    require(len(by_va) == len(rows) == len({r['probe']['start'] for r in rows}) == 28, 'extent count')
    record['offset'] = len(blob)
    report.update(tracker=record, direct=direct, control=dict(quorum=q, offsets=mask,
                  differences=diff, source=y.hex(), locations=sites))
    return blob+caller, report


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    data = (ROOT/'artifacts/node/115/hl-node').read_bytes()
    require(digest(data) == v.SHA, 'node digest')
    node = Image(data, True)
    with tempfile.TemporaryDirectory(dir=ROOT/'work') as d:
        first, second = [examine(node, *compile_candidate(Path(d)/run)) for run in ('a', 'b')]
    require(first == second, 'build drift')
    body, report = first
    for ext, raw in [('bin', body), ('json', (json.dumps(report, indent=1)+'\n').encode())]:
        path = HERE/('withdrawal.'+ext)
        if args.write:
            path.write_bytes(raw)
        require(path.read_bytes() == raw, 'comparison drift')
    print('RE-010 #3917 Linux x86-64 node #115', v.SHA)
    for subset in (report['direct'], [r['node']['start'] for r in report['records']]):
        group = [r['comparison'] for r in report['records'] if r['node']['start'] in subset]
        print(len(group), 'callees,', sum(i['raw_equal'] for i in group), 'raw equal,',
              sum(i['raw_equal_bytes'] for i in group), '/', sum(i['bytes'] for i in group),
              'raw bytes,', sum(i['non_relocation_bytes'] for i in group), 'equal outside',
              sum(i['relocation_bytes'] for i in group)//4, 'RELA fields')
    print('Tracker still differs in six stack operands. Two clean paired builds and controls passed.')


if __name__ == '__main__':
    main()
