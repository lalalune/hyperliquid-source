"""RE-010 #3917. Compare withdrawal promotion, collection and sort in one ThinLTO link."""
import argparse
import json
from pathlib import Path
import subprocess
import tempfile

from elftools.elf.elffile import ELFFile

from collector import (COLLECT, EMPTY, FIRST, GRAPH, GUARD, HERE, ITER, RELEASE,
                       RING, ROOT, ROW, SECOND, SHA, SLICE, TREE, TWIN, VALUE,
                       VECTOR, VOTES, a, census, check_link, edge, fails, hash_bytes,
                       need, rows, word)

PROMOTE, SORT, INSERT = 0x388d4b0, 0x36e48d0, 0x43752e0
P_DROP, S_DROP, APPEND = 0x38f37b0, 0x36d80d0, 0x35600d0
DRIFT, QUICK = 0x3e18110, 0x426e410
COPIES = (P_DROP, S_DROP, VECTOR)
PATHS = {
    PROMOTE: {45: COLLECT, 236: APPEND, 280: RELEASE, 346: INSERT, 380: SORT,
              398: P_DROP, 457: P_DROP},
    SORT: {178: DRIFT, 186: RELEASE, 266: S_DROP},
    INSERT: {}, P_DROP: {8: RELEASE}, S_DROP: {8: RELEASE},
    **{va: GRAPH[va] for va in (COLLECT, ITER, SLICE, ROW, VECTOR, RELEASE, TWIN,
                                RING, GUARD, VALUE, EMPTY)},
}
# Target GOT slot to symbol fragment and target pointee or imported name.
SLOTS = {
    0x64df480: ('malloc', 0x6355830),
    0x64df490: ('18handle_alloc_error', 0x141e251),
    0x64df498: ('7raw_vec12handle_error', 0x141e264),
    0x64df4a0: ('sdallocx', 0x635de30),
    0x64df4c0: ('16panic_in_cleanup', 0x1680cab),
    0x64e9008: ('14driftsort_main', SORT),
    0x64e9ad8: ('9quicksort9quicksort', QUICK),
    0x64dfb50: ('memcmp', 'memcmp'),
    0x64df508: ('memcpy', 'memcpy'),
}
FLAGS = ['rustc', '+1.95.0', '--edition=2024', '-Copt-level=3', '-Coverflow-checks=yes',
         '-Csymbol-mangling-version=v0', '-Cllvm-args=-memssa-check-limit=40',
         '-Awarnings', '--cfg', 'outer']
MODEL = ['--crate-type=rlib', '-Cembed-bitcode=yes', 'model.rs']
LINK = ['--extern', 'model=libmodel.rlib', '-Clto=thin', '-Csave-temps',
        '--crate-type=cdylib', '-Clink-arg=-Wl,--emit-relocs', '-Clink-arg=-Wl,-Map=layout.map', 'hold.rs']


def build(path, units):
    path.mkdir()
    prefix = census.source().split('fn main()')[0].replace('#[cfg(any(voter, cleanup))]', '')
    roots = (VOTES/'roots.rs').read_text().rstrip().replace('fn main()', 'pub fn retain()')
    need(roots.endswith('}'), 'root boundary')
    (path/'model.rs').write_text(prefix + roots[:-1] + (HERE/'promotion.rs').read_text())
    (path/'hold.rs').write_text('#[unsafe(no_mangle)]\npub fn retain_model(){ model::retain(); }\n')
    for args in (MODEL, LINK):
        subprocess.run([*FLAGS, f'-Ccodegen-units={units}', *args], cwd=path, check=True)


def linked_dest(addr, code, off, kind, got):
    dst = addr + off + 4 + word(code, off)
    if kind == 4:
        need(code[off-1] == 0xe8, 'direct call')
        return dst
    need(kind == 9 and code[off-2:off] == b'\xff\x15' and dst in got, 'GOT call')
    return got[dst]


def check(t, va, code, links, table, calls):
    mask = {r['offset']+j for r in links for j in range(4)}
    need(len(mask) == len(links)*4 and all(0 <= i < len(code) and not code[i] for i in mask),
         'RELA placeholders')
    need(all(r['addend'] == -4 and r['kind'] in (4, 9) for r in links), 'RELA')
    body, ops = rows.rows.compare(t, va, code, links, table)
    found = {}
    for r, op in zip(links, ops, strict=True):
        off, sym = r['offset'], r['symbol']
        if r['kind'] == 9:
            slot = int(op['slot'], 16)
            need(slot in SLOTS, 'unknown slot')
            fragment, dst = SLOTS[slot]
            need(fragment in sym, 'wrong GOT symbol')
            if isinstance(dst, str):
                need(op['imported'].split('@')[0] == dst, 'import')
            else:
                need(int(op['destination'], 16) == dst, 'GOT destination')
            if dst not in (SORT, QUICK):
                continue
            need(body[off-2:off] == b'\xff\x15', 'target indirect call')
        elif sym == '_Unwind_Resume':
            need(op['destination'] == '0x63f0a50', 'unwind PLT')
            continue
        else:
            dst = int(op['destination'], 16)
            edge(t, va, off, dst)
        found[off] = dst
    need(found == calls, 'call map')
    return ops, sum(x == y for x, y in zip(body, code, strict=True)), len(body)-len(mask)


def distinct(entries):
    need(len(set(entries)) == len(entries), 'collapsed definitions')


def inspect(t, path, units):
    files = sorted(path.glob('hold.model*.o'))
    objs = [rows.insert.Object(p) for p in files]
    # Two local cleanup copies have identical names. Match the input section
    # and its object file in the LLD map as well as the output symbol.
    layout = {}
    for line in (path/'layout.map').read_text().splitlines():
        fields = line.split(maxsplit=4)
        if len(fields) != 5 or not fields[4].startswith('hold.model'):
            continue
        file, sep, name = fields[4].partition(':(.text.')
        if sep and name.endswith(')'):
            layout[file, name[:-1]] = int(fields[0], 16), int(fields[2], 16)
    syms = {(i, n): (obj, sec, v, z) for i, obj in enumerate(objs)
            for n, kind, sec, v, z in obj.symbols if kind == 2 and sec and z}
    with (path/'libhold.so').open('rb') as f:
        elf = ELFFile(f)
        tab = elf.get_section_by_name('.symtab')
        text = elf.get_section_by_name('.text')
        base, data = text['sh_addr'], text.data()
        got = {r['r_offset']: r['r_addend'] for r in elf.get_section_by_name('.rela.dyn').iter_relocations()
               if r['r_info_type'] == 8}
        labels = {(s['st_value'], s.name): s['st_size'] for s in tab.iter_symbols()
                  if s['st_info']['type'] == 'STT_FUNC'}
    root, = [k for k in syms if k[1].startswith('_RINvXs1o_') and '11WithdrawKey' in k[1]
             and '9from_iter' in k[1] and '9vec_deque9into_iter' in k[1]]
    start, = [addr for addr, name in labels if name == root[1]]
    keys = {PROMOTE: (root, start)}
    paths = dict(PATHS)
    gaps = {APPEND: 2517, TREE: 1733, FIRST: 958, SECOND: 850}
    if units == 5:
        gaps[DRIFT] = 2051
    else:
        paths[DRIFT] = dict.fromkeys((406, 1437, 1535, 2125), QUICK)
        gaps[QUICK] = 4334
    records, omitted = [], []
    for va in [*paths, *gaps]:
        key, addr = keys[va]
        obj, sec, v, size = syms[key]
        code = obj.content(sec)[v:v+size]
        file = files[key[0]].name
        need(layout[file, key[1]] == (addr, size), 'linked input section')
        need(labels[addr, key[1]] == size, 'linked symbol')
        linked = data[addr-base:addr-base+size]
        rels = [dict(offset=pos-v, kind=k, width=4, addend=add, symbol=sym)
                for pos, k, add, sym in obj.relocations(sec)]
        mask = {r['offset']+j for r in rels for j in range(4)}
        need(len(linked) == size and all(i in mask or x == y for i, (x, y)
                                          in enumerate(zip(code, linked))), 'linked body')
        rec = dict(target=t.fdes[va], target_sha256=hash_bytes(t.body(va)), unit=key[0],
                   file=file, name=key[1], size=size, source_sha256=hash_bytes(code), object_hex=code.hex(),
                   linked_va=addr, linked_hex=linked.hex(), relocations=rels)
        if va in gaps:
            need(size == gaps[va] and size != len(t.body(va)), 'unexpected gap')
            omitted.append(rec)
            continue
        name = '.gcc_except_table.'+key[1]
        table = obj.content(obj.names.index(name)) if name in obj.names else b''
        args = rels, table, paths[va]
        ops, raw, equal = check(t, va, code, *args)
        frames = a.unwind(t, va, obj, key[1], size)
        if table:
            fde, cie = a.frame(obj, key[1], size)
            fails(a.check_frame, t, va, fde[:21]+bytes([fde[21]^1])+fde[22:], cie)
            fails(check, t, va, code, rels, bytes([table[0]^1])+table[1:], paths[va])
        fails(check, t, va, code[:-1], *args)
        for at in (0, size-1):
            bad = bytearray(code)
            bad[at] ^= 1
            fails(check, t, va, bad, *args)
        for i, r in enumerate(rels):
            off = r['offset']
            fails(check, t, va, code, rels[:i]+rels[i+1:], table, paths[va])
            fails(check, t, va, code, rels[:i]+[dict(r, addend=-3)]+rels[i+1:], table, paths[va])
            if off not in paths[va]:
                continue
            dst = paths[va][off]
            child = a.follow(syms, key, r['symbol'])
            dest = linked_dest(addr, linked, off, r['kind'], got)
            need((dest, child[1]) in labels, 'linked callee')
            need(keys.setdefault(dst, (child, dest)) == (child, dest), 'inconsistent destination')
            r.update(callee=dst, linked_callee=dest)
            if r['kind'] == 4:
                bad = bytearray(linked)
                bad[off] ^= 1
                fails(check_link, addr, bad, off, dest)
            else:
                slot = addr+off+4+word(linked, off)
                r['linked_slot'] = slot
                fails(linked_dest, addr, linked, off, 9, {k: v for k, v in got.items() if k != slot})
        records.append(dict(rec, exception=table.hex(), frames=frames, operands=ops,
                            raw=raw, unmasked=equal))
    need(set(keys) == set(paths) | set(gaps), 'reachable set')
    copies = [keys[va][1] for va in COPIES]
    if units == 5:
        distinct([v[1] for v in keys.values()])
        distinct([v[0] for v in keys.values()])
    else:
        fails(distinct, copies)
        need(keys[S_DROP] == keys[VECTOR], 'expected shared cleanup')
        distinct([v[1] for k, v in keys.items() if k != VECTOR])
    for rec in records:
        for r in rec['relocations']:
            if r.get('callee') in COPIES:
                for other in set(copies)-{r['linked_callee']}:
                    fails(check_link, rec['linked_va'], bytes.fromhex(rec['linked_hex']),
                          r['offset'], other)
    return dict(units=units, copies=copies, records=records, gaps=omitted)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    need(hash_bytes((ROOT/'artifacts/node/115/hl-node').read_bytes()) == SHA, 'digest')
    t = rows.insert.Target()
    print('RE-010 #3917 Linux x86-64 node #115', SHA)
    reports = []
    with tempfile.TemporaryDirectory(dir=ROOT/'work') as tmp:
        for n in (5, 6):
            for cmd in (MODEL, LINK):
                print(*FLAGS, f'-Ccodegen-units={n}', *cmd)
            runs = []
            for i in range(2):
                path = Path(tmp)/f'b{n}_{i}'
                build(path, n)
                runs.append(inspect(t, path, n))
            report = runs[0]
            need(report == runs[1], 'repeat link')
            reports.append(report)
            print('cleanup destinations', *map(hex, report['copies']))
            for gap in report['gaps']:
                va = gap['target']['start']
                print('extent mismatch', hex(va), gap['size'], 'vs', len(t.body(va)))
    unique = {}
    for report in reports:
        for r in report['records']:
            va = r['target']['start']
            other = unique.setdefault(va, r)
            need(all(r[k] == other[k] for k in ('object_hex', 'operands', 'exception')),
                 'overlap')
    layouts = {}
    for va, r in unique.items():
        layouts.setdefault(r['source_sha256'], set()).add(va)
        print(hex(va), r['size'], r['raw'], r['unmasked'], len(r['relocations']),
              len(bytes.fromhex(r['exception'])))
    need([g for g in layouts.values() if len(g) > 1] == [set(COPIES), {ROW, TWIN}], 'copies')
    for group in [reports[0]['records'], list(unique.values())]:
        print('VAs layouts bytes raw unmasked fields calls', len(group),
              len({r['source_sha256'] for r in group}),
              *(sum(r[k] for r in group) for k in ('size', 'raw', 'unmasked')),
              sum(len(r['relocations']) for r in group),
              sum('callee' in link for r in group for link in r['relocations']))
    data = (json.dumps(dict(sha256=SHA, builds=reports), indent=1, sort_keys=True)+'\n').encode()
    path = HERE/'promotion.json'
    if args.write:
        path.write_bytes(data)
    else:
        need(path.read_bytes() == data, 'saved results')
    print('Two builds per configuration and controls passed.')


if __name__ == '__main__':
    main()
