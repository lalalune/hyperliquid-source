#!/usr/bin/env python3
"""MIT. RE-010 #3928. Static ELF comparison of the concrete demotion call chain."""
from pathlib import Path
from hashlib import sha256
import json
import os
import struct
import subprocess as sp
import sys
import tempfile

import capstone

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
WORK = ROOT / 'work/i3928-step2-b'
sys.path.insert(0, str(ROOT / 'tools'))
import unwind_compare_115 as uc

BASE = '84a4baf3e7cf2191f7e6b0f1a262c3c94e6255cb'
HIST = '648288db372f8283fe836228dbbdc21efbcad1b0'
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
PRIOR = 'RE-001-node115-l1map-oracle-entries/'
ENTRY, COLLECT, CLEAN, RESERVE, GROW = 0x3cd31a0, 0x3ddb3a0, 0x3d8c280, 0x43bd910, 0x43bd550
FREE, PANIC, ERROR, MALLOC, RESUME = 0x64df4a0, 0x64df4c0, 0x64df498, 0x64df480, 0x63f0a50
RUST = ['rustc', '+1.95.0', '--edition=2024', '--target=x86_64-unknown-linux-gnu',
        '-Copt-level=3', '-Coverflow-checks=yes', '--crate-name=entry', 'entry.rs']
# Field offsets measured from STT_FUNC. Slot coordinates for GOTPCREL, code VAs for PLT32.
SLOTS = {FREE: ('_rjem_sdallocx', 0x635de30), PANIC: ('panic_in_cleanup', 0x1680cab),
         ERROR: ('raw_vec12handle_error', 0x141e264), MALLOC: ('_rjem_malloc', 0x6355830),
         0x64df580: ('_rjem_rallocx', 0x635a790), 0x64df588: ('_rjem_realloc', 0x635a7a0),
         0x64df590: ('_rjem_mallocx', 0x63577f0)}
PLAN = {
    ENTRY: (940, [(164, COLLECT), (188, 0x39371d0), (237, 0x4558710), (310, 0x38933f0),
                  (326, 0x39371d0), (513, 0x4532720), (524, 0x4532720), (556, FREE),
                  (619, 0x35bf030), (829, 0x4532720), (860, FREE), (868, PANIC),
                  (909, RESUME), (936, RESUME)]),
    COLLECT: (626, [(55, ERROR), (77, MALLOC), (311, 0x390d680), (456, 0x393d7c0),
                    (517, RESERVE), (548, 0x393d7c0), (556, PANIC), (579, 0x393d7c0),
                    (589, CLEAN), (597, PANIC), (608, 0x393d7c0), (616, RESUME), (622, PANIC)]),
    CLEAN: (94, [(8, 0x3da7270), (43, FREE), (82, FREE), (90, RESUME)]),
    RESERVE: (142, [(19, ERROR), (96, GROW), (138, ERROR)]),
    GROW: (233, [(111, 0x64df580), (125, 0x64df588), (168, 0x64df590), (179, MALLOC)]),
}
ROLE = {COLLECT: 'SpecFromIter', CLEAN: 'Vec$LT$$LP$entry..keys..ReferenceOracleKey$C$entry..Value',
        RESERVE: 'do_reserve_and_handle', GROW: 'finish_grow', 0x39371d0: 'map..BTreeMap',
        0x4558710: 'binary_search_by', 0x38933f0: 'FromIterator', 0x4532720: 'ReferenceOracleKey',
        0x35bf030: 'search_tree', 0x390d680: 'dying_next', 0x393d7c0: 'map..IntoIter',
        0x3da7270: 'Vec$LT$T$C$A$GT$$u20$as'}


def check(ok, reason):
    if not ok:
        raise ValueError(reason)


def digest(b):
    return sha256(b).hexdigest()


def pinned(path, rev=BASE):
    return sp.check_output(['git', 'show', rev+':'+path], cwd=ROOT)


def packet(path):
    return pinned('research/work-items/'+path)


def sources(d, grow):
    # Reproduce the earlier early-local variant, limited to the historical entry method.
    src = pinned('src/node115-base/src/l1_map.rs', HIST)
    check(digest(src) == '078e5d6b1a638c2642d48f4c360d5cdb114a634bb6e99f8783a0caa649743fdf', 'map')
    for old, new in [
        (b'self.demote_if_small(Self::ENTRY_LIMIT / 2);',
         b'let vacant; self.demote_if_small(Self::ENTRY_LIMIT / 2);'),
        (b'Err(idx) => Entry::Vacant(VacantEntry::Small { map: rows, idx, key }),',
         b'Err(idx) => { vacant = VacantEntry::Small { map: rows, idx, key }; Entry::Vacant(vacant) },')]:
        check(src.count(old) == 1, 'map edit')
        src = src.replace(old, new)
    jem = packet('RE-001-node115-oracle-row-cleanup/cleanup.rs').split(b'mod jem {\n')[1].split(b'\n}\n')[0]+b'\n'
    if grow:
        check(jem.endswith(b'    }\n'), 'allocator impl')
        jem = jem[:-6]+packet('RE-008-node115-close23-staking-proof/realloc.rs')+b'    }\n'
    entry = packet(PRIOR+'entry.rs')
    if grow:
        entry += (HERE/'consumer.rs').read_bytes()
    files = {'l1_map.rs': src, 'jem.rs': jem, 'entry.rs': entry,
             'keys.rs': packet('RE-007-risk-oracle-tree-search/search.rs')}
    for name, data in files.items():
        (d/name).write_bytes(data)
    return {k: digest(v) for k, v in files.items()}


def run(d, cmd):
    # The caller owns the only token, independently of rustc's partition count.
    r, w = os.pipe()
    try:
        env = dict(os.environ, TMPDIR=str(d), CARGO_NET_OFFLINE='true', CARGO_BUILD_JOBS='1',
                   CARGO_MAKEFLAGS=f'-j --jobserver-auth={r},{w}')
        sp.run(cmd, cwd=d, check=True, env=env, pass_fds=(r, w))
    finally:
        os.close(r)
        os.close(w)


def tests(d):
    (d/'cases.rs').write_bytes((HERE/'cases.rs').read_bytes())
    with (d/'entry.rs').open('a') as f:
        f.write('\n#[cfg(test)] mod cases;\n')
    cmd = RUST+['--test', '-Ccodegen-units=1', '-o', 'unit']
    run(d, cmd)
    run(d, ['./unit', '--test-threads=1'])
    # Deliberately cross the exact strict boundary at 0x3cd31ca in a scratch copy.
    source = (d/'l1_map.rs').read_bytes()
    check(source.count(b'tree.len() < minimum') == 1, 'boundary mutation')
    (d/'l1_map.rs').write_bytes(source.replace(b'tree.len() < minimum', b'tree.len() <= minimum'))
    run(d, cmd[:-1]+['inclusive'])
    test = 'cases::tree_to_ring_moves_and_preserves_nested_allocations'
    bad = sp.run(['./inclusive', '--test-threads=1', '--exact', test], cwd=d, text=True,
                 stdout=sp.PIPE, stderr=sp.STDOUT, env=dict(os.environ, RUST_BACKTRACE='0'))
    check(bad.returncode == 101 and test+' ... FAILED' in bad.stdout and
          'left: false' in bad.stdout and 'right: true' in bad.stdout, 'missed 32-row mutation')
    print('Rust negative control rejected inclusive demotion at length 32')
    return dict(command=cmd, cases=digest((d/'cases.rs').read_bytes()),
                source=digest((d/'entry.rs').read_bytes()))


def build(d, limit, grow):
    hashes = sources(d, grow)
    cmd = RUST+['--crate-type=cdylib', '-Clto=thin', '-Ccodegen-units=16', '-Csave-temps',
                '-Clinker=true', '-Cllvm-args=-threads=1', f'-Cllvm-args=-import-instr-limit={limit}',
                '-o', 'libentry.so']
    run(d, cmd)
    return dict(command=cmd, sources=hashes)


def functions(d):
    out = {}
    for path in sorted(d.glob('libentry.entry.*rcgu.o')):
        obj = uc.Object(path.read_bytes())
        for names, section, start, size in obj.functions():
            for name in names:
                out.setdefault(name, []).append((obj, section, start, size, path.name))
    return out


def read(defs, name):
    (obj, sec, start, size, path), = defs[name]
    body = obj.section(sec)
    check(start == 0 and size == len(body) and obj.section_name(sec).startswith('.text.'), name)
    rels = [(at, kind, add, obj.symbol(idx)) for at, (kind, idx, add)
            in sorted(obj.relocations(sec).items())]
    return dict(symbol=name, object=path, object_sha256=digest(obj.data), length=size,
                body_sha256=digest(body), raw=body.hex(), rela=rels)


def root(defs):
    name, = [n for n in defs if 'L1Map' in n and '5entry17h' in n]
    return read(defs, name)


def follow(defs, row, pos):
    symbol, = [s for off, k, a, s in row['rela'] if (off, k, a) == (pos, 4, -4)]
    return read(defs, symbol)


def access(node, sec, addr, size):
    pos = node._offset(sec, addr)
    check(node._offset(sec, addr+size-1) == pos+size-1, 'section bounds')
    return node.data[pos:pos+size]


def bindings(node):
    expected = {slot: va for slot, (_, va) in SLOTS.items()}
    expected[0x64efa28] = 0x5cad7b0
    def rela(section):
        s = node.secs[section]
        return struct.iter_unpack('<QQq', access(node, section, s['address'], s['size']))
    found = [(at, kind, add) for at, kind, add in rela('.rela.dyn') if at in expected]
    check(sorted(found) == sorted((p, 8, va) for p, va in expected.items()), 'relative bindings')
    stub = access(node, '.plt', RESUME, 6)
    slot = RESUME+6+struct.unpack('<i', stub[2:])[0]
    item, = [(kind, add) for at, kind, add in rela('.rela.plt') if at == slot]
    sym = list(node._symtab('.dynsym', '.dynstr'))[item[0] >> 32][0]
    check(stub[:2] == b'\xff\x25' and slot == 0x64ee178 and (item[0] & 0xffffffff, item[1], sym)
          == (7, 0, '_Unwind_Resume'), 'resume PLT')
    return dict(relative={hex(k): hex(v) for k, v in expected.items()},
                resume=dict(va=hex(RESUME), stub=stub.hex(), slot=hex(slot), symbol=sym))


def unwind(node, defs, name, va):
    (obj, sec, _, _, _), = defs[name]
    actual = obj.frame(sec, 0)
    target = node.frame(va)
    check(not uc.differences(actual, target), 'frame '+hex(va))
    idx, begin, end, (cie, desc), cp = obj._sites[sec, 0]
    rr = obj.relocations(idx)
    check(obj.place(rr[begin+8]) == (sec, 0), 'object PC')
    ca, fa, la = (target[k] for k in ('cie_va', 'fde', 'lsda_va'))
    raw = obj.section(idx)[begin:end]
    ci, fd = bytearray(cie), bytearray(raw)
    struct.pack_into('<Ii', fd, 4, fa+4-ca, va-fa-8)
    lsda = b''
    if la is not None:
        check(desc['augmentation'] == 'zPLR' and obj.symbol(rr[cp+19][1]) ==
              'DW.ref.rust_eh_personality', 'personality')
        ds, off = obj.place(rr[cp+19])
        (at, (typ, sym, add)), = obj.relocations(ds).items()
        check((off, at, typ, obj.symbol(sym), add) == (0, 0, 1, 'rust_eh_personality', 0), 'DW.ref')
        struct.pack_into('<i', ci, 19, 0x64efa28-ca-19)
        tab, off = obj.place(rr[begin+17])
        lsda = obj.section(tab)
        check(not off and not obj.relocations(tab) and
              lsda == access(node, '.gcc_except_table', la, len(lsda)), 'LSDA bytes')
        struct.pack_into('<i', fd, 17, la-fa-17)
    check({p-begin for p in rr if begin <= p < end} == ({8, 17} if la else {8}), 'FDE fields')
    check({p-cp for p in rr if cp <= p < cp+len(cie)} == ({19} if la else set()), 'CIE fields')
    check(ci == node._record_bytes(ca) and fd == node._record_bytes(fa), 'full CIE/FDE')
    return dict(cie=hex(ca), fde=hex(fa), lsda=hex(la) if la else None, cie_raw=cie.hex(),
                fde_raw=raw.hex(), placed_cie=ci.hex(), placed_fde=fd.hex(), table=lsda.hex(),
                sites=target['sites'], filters=target['filters'])


def place(va, raw, rels, plan, target):
    check(len(raw) == len(target), 'extent mismatch')
    out = bytearray(raw)
    for (pos, kind, add, symbol), (at, dest) in zip(rels, plan, strict=True):
        check((pos, kind, add) == (at, 9 if dest in SLOTS else 4, -4), 'RELA tuple')
        check(out[pos:pos+4] == bytes(4), 'placeholder')
        struct.pack_into('<i', out, pos, dest+add-(va+pos))
    check(out == target, 'placed text')
    return out


def reject(*args):
    try:
        place(*args)
    except ValueError:
        return
    raise ValueError('missed corruption')


def compare(node, defs):
    # Every new callee is selected by a unique relocation of its actual caller.
    entry = root(defs)
    collect = follow(defs, entry, 164)
    reserve = follow(defs, collect, 517)
    chain = {ENTRY: entry, COLLECT: collect, CLEAN: follow(defs, collect, 589),
             RESERVE: reserve, GROW: follow(defs, reserve, 96)}
    seen, outside, asm = {}, {}, []
    for va, row in chain.items():
        n, plan = PLAN[va]
        check(node.fdes[va]['end'] == va+n, 'target FDE')
        target = access(node, '.text', va, n)
        src, rels = bytes.fromhex(row['raw']), row['rela']
        linked = place(va, src, rels, plan, target)
        ins = list(capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64).disasm(target, va))
        starts = {i.address for i in ins}
        check(sum(i.size for i in ins) == n, 'instruction coverage')
        by_end = {i.address+i.size: i for i in ins}
        for i in ins:
            if i.mnemonic.startswith('j') and i.op_str.startswith('0x'):
                check(int(i.op_str, 16) in starts, 'internal jump')
            asm.append(f'{i.address:x}  {i.bytes.hex():30} {i.mnemonic} {i.op_str}'.rstrip())
        edges = []
        for j, ((pos, kind, add, sym), (_, addr)) in enumerate(zip(rels, plan, strict=True)):
            i = by_end[va+pos+4]
            check(i.bytes[:-4] in ((b'\xff\x15', b'\xff\x25') if kind == 9 else (b'\xe8',)),
                  'instruction at field')
            check(i.address+i.size+struct.unpack('<i', i.bytes[-4:])[0] == addr, 'edge VA')
            if addr in SLOTS:
                check(sym.endswith(SLOTS[addr][0]), 'GOT symbol')
            elif addr == RESUME:
                check(sym == '_Unwind_Resume', 'resume symbol')
            else:
                check(ROLE[addr] in sym and addr in node.fdes and sym in defs, 'callee '+sym)
                if addr in chain:
                    check(sym == chain[addr]['symbol'], 'same-build definition')
                elif addr not in outside:
                    dep = read(defs, sym)
                    dep['native_length'] = node.fdes[addr]['end']-addr
                    dep['raw_equal'] = bytes.fromhex(dep['raw']) == node.body(addr, dep['native_length'])
                    outside[addr] = dep
            check(seen.setdefault(addr, sym) == sym, 'shared destination')
            edges.append(dict(site=hex(i.address), field=pos, destination=hex(addr),
                              operand=i.bytes[-4:].hex(), same_build=addr in chain))
            # A one-byte redirection passes a masked comparison. Require actual placement.
            wrong = bytearray(target)
            struct.pack_into('<i', wrong, pos, addr+1+add-(va+pos))
            reject(va, src, rels, plan, wrong)
            for change in [(pos, kind, -3, sym), (pos, 4 if kind == 9 else 9, add, sym)]:
                bad = rels.copy()
                bad[j] = change
                reject(va, src, bad, plan, target)
        fields = {q for p, _ in plan for q in range(p, p+4)}
        for p in range(n):
            bad = bytearray(src)
            bad[p] ^= 1
            reject(va, bad, rels, plan, target)
        reject(va, src[:-1], rels, plan, target)
        reject(va, src+b'\0', rels, plan, target)
        diff = [i for i, (x, y) in enumerate(zip(src, target)) if x != y]
        check(set(diff) <= fields, 'non-relocation differences')
        frame = unwind(node, defs, row['symbol'], va)
        for start, length, pad, action in frame['sites'] or []:
            check(va+start in starts and start+length <= n and (not pad or va+pad in starts),
                  'exception site')
        if va == COLLECT:
            # Decoded by the existing LSDA parser from compiler and target bytes separately.
            for call, landing in [(0x3ddb4d6, 0x3ddb5d5), (0x3ddb567, 0x3ddb5d0),
                                  (0x3ddb5a4, 0x3ddb5b8), (0x3ddb5ec, 0x3ddb60c)]:
                sites = [va+pad for start, count, pad, _ in frame['sites']
                         if va+start <= call < va+start+count]
                check(sites == [landing] and call in starts, 'collector landing path')
        row.update(va=hex(va), end=hex(va+n), file_offset=hex(node._offset('.text', va)),
                   target=target.hex(), target_sha256=digest(target), placed=linked.hex(),
                   raw_equal=n-len(diff), raw_diff=diff, unmasked=n-len(fields), placed_equal=n,
                   edges=edges, frame=frame, rejected=dict(flips=n, extents=2, redirects=len(plan),
                                                         kinds=len(plan), addends=len(plan)))
    check(len(set(seen.values())) == len(seen), 'ambiguous mapping')
    return dict(bodies=list(chain.values()), frontier={hex(k): v for k, v in outside.items()}), '\n'.join(asm)+'\n'


def control(node, limit, prior):
    with tempfile.TemporaryDirectory(dir=WORK) as tmp:
        d = Path(tmp)
        result = build(d, limit, False)
        defs = functions(d)
        entry = root(defs)
        collect = follow(defs, entry, 164)
        check(entry['body_sha256'] == prior['records'][1]['source_body_sha256'], 'historical parent')
        result.update(entry=entry, collect=collect)
        if limit == 45:
            old = prior['helpers'][hex(ENTRY)][hex(COLLECT)]
            check(collect['length'] == 723 and collect['raw'] == old['source']
                  and old['target'] == node.body(COLLECT, 626).hex(), 'original miss')
            check([p for p, _, _, sym in collect['rela'] if 'dying_next' in sym] ==
                  [295, 467, 525], 'inlined drop loop')
            reject(COLLECT, bytes.fromhex(collect['raw']), collect['rela'], PLAN[COLLECT][1],
                   node.body(COLLECT, 626))
            print('Historical import limit 45 reproduced 940 -> 723 (expected 626), rejected')
        else:
            reserve = follow(defs, collect, 517)
            grow = follow(defs, reserve, 96)
            check(collect['length'] == 626 and grow['length'] == 349, 'growth control')
            reject(GROW, bytes.fromhex(grow['raw']), grow['rela'], PLAN[GROW][1], node.body(GROW, 233))
            result.update(reserve=reserve, grow=grow)
            print('Import limit 100 alone yielded 940 -> 626, default reallocation 349 vs 233, rejected')
        return result


def main():
    check(sys.argv[1:] in ([], ['--write']), 'usage: verify.py [--write]')
    WORK.mkdir(parents=True, exist_ok=True)
    data = (ROOT/uc.TARGET).read_bytes()
    check(digest(data) == SHA, 'target')
    rustc = sp.check_output(['rustc', '+1.95.0', '-Vv'], text=True)
    check('59807616e1fa2540724bfbac14d7976d7e4a3860' in rustc and 'LLVM version: 22.1.2' in rustc, 'compiler')
    print(HERE.name, 'node115', SHA, 'base', BASE)
    print(rustc.rstrip(), 'Capstone', capstone.__version__)
    node = uc.Image(data, uc.TARGET_NAMES)
    prev = packet(PRIOR+'census.json')
    prior = json.loads(prev)
    check(prior['target_sha256'] == SHA and prior['records'][1]['start'] == ENTRY, 'baseline')
    result = dict(target=SHA, base=BASE, map_revision=HIST, rustc=rustc,
                  baseline_sha256=digest(prev), bindings=bindings(node))
    result['controls'] = [control(node, n, prior) for n in (45, 100)]
    for i in range(2):
        with tempfile.TemporaryDirectory(dir=WORK) as tmp:
            d = Path(tmp)
            config = build(d, 100, True)
            records, asm = compare(node, functions(d))
            check(records['bodies'][1]['raw'] == result['controls'][1]['collect']['raw'], 'collector drift')
            if not i:
                result.update(build=config, **records)
                result['tests'] = tests(d)
                first = asm
            else:
                check(config == result['build'] and all(result[k] == v for k, v in records.items())
                      and asm == first, 'clean repeat')
            print('Passed final build', i+1)
    for name, contents in [('records.json', json.dumps(result, indent=2)+'\n'), ('target.asm', asm)]:
        if '--write' in sys.argv:
            (HERE/name).write_text(contents, encoding="utf-8")
        check((HERE/name).read_text(encoding="utf-8") == contents, 'stale '+name)
    for b in result['bodies']:
        print(b['va'], 'raw', b['raw_equal'], '/', b['length'], 'outside RELA', b['unmasked'],
              'placed', b['placed_equal'], 'FDE', len(b['frame']['placed_fde'])//2,
              'LSDA', len(b['frame']['table'])//2, 'rejected', b['rejected'])
    for addr, dep in result['frontier'].items():
        print('Other callee', addr, dep['length'], '/', dep['native_length'], 'raw equal', dep['raw_equal'])
    print('PASS identical selected objects and records. No new windows or gate credit.')


if __name__ == '__main__':
    main()
