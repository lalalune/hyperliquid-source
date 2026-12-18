"""Check the actual drain-to-flush call in both alternate ThinLTO links."""
import json
from pathlib import Path
import runpy
import struct
import sys

HERE = Path(__file__).resolve().parent
parent = runpy.run_path(str(HERE.parent / 'check.py'))
ROOT, Image, bp, elf, dest, cfi, SHA = (
    parent[k] for k in ('ROOT', 'Image', 'bp', 'elf', 'dest', 'cfi', 'SHA'))
require = bp.require
FLUSH, ERROR, OUTER = 0x1533e80, 0x1538380, 0x14c4d00
RESUME = 0x63f0a50
IMPORTS = {0x64dffc0: 'write', 0x64dffc8: '__errno_location', 0x64df568: 'memmove'}
CALLS = {0x64df570: (0x16817e0, 'slice_index_fail'), 0x64df578: (0x5caa040, 'BufGuard'),
         0x64df4c0: (0x1680cab, 'panic_in_cleanup'), 0x64df4a0: (0x635de30, '_rjem_sdallocx')}
LIB = '/rustc/59807616e1fa2540724bfbac14d7976d7e4a3860/library/'
DATA = {0x63fd680: ('failed to write the buffered data', 23, 0),
        0x64c34d0: (LIB+'std/src/io/buffered/bufwriter.rs', 211, 29),
        0x64c3960: (LIB+'core/src/slice/index.rs', 1020, 51)}
FIELDS = {43: 0x64dffc0, 50: 0x64dffc8, 167: ERROR, 189: 0x63fd680,
          238: 0x64df568, 272: 0x64c34d0, 284: 0x64df570, 293: 0x64c3960,
          304: 0x64df570, 328: 0x64df578, 336: RESUME, 342: 0x64df4c0}
DROPS = {107: 0x64df4a0, 134: 0x64df4a0, 181: 0x64df4a0, 197: 0x64df4a0, 205: RESUME}


def constant(im, addr, spec):
    text, x, y = spec
    data = text.encode()
    ptr = im.slots[addr]
    require(im.read(addr, 24) == struct.pack('<QQII', 0, len(data), x, y)
            and im.read(ptr, len(data)) == data, 'static or panic location')
    return ptr


def replay(node, build, checked_drain=None):
    report, code = checked_drain if checked_drain else parent['compare'](node, build)
    row, = report['records']
    helpers = {h['target']: h for h in report['helpers']}
    funcs = {a: (s, n) for s, k, _, a, n in elf['symtab'](build.data, build.secs)
             if k == 2 and n}
    rel = list(struct.iter_unpack('<QQq', build.section('.rela.text')))
    sites = {}
    additional = {}

    def body(addr):
        symbol, size = funcs[addr]
        return dict(symbol=symbol, source=addr, source_hex=build.read(addr, size).hex(),
                    relocations=[dict(offset=o-addr, kind=i & 0xffffffff, addend=add)
                                 for o, i, add in rel if addr <= o < addr+size])

    def check(start, addr, fields, size, lsda_size):
        entry = body(addr)
        source = bytes.fromhex(entry['source_hex'])
        native = node.read(start, size)
        masks = entry['relocations']
        require(len(source) == size and node.fdes[start]['end'] == start+size
                and build.fdes[addr]['end'] == addr+size, 'FDE/symbol extent')
        require([r['offset'] for r in masks] == list(fields), 'relocation inventory')
        edges = []
        for r in masks:
            pos = r['offset']
            target, linked = dest(native, start, pos), dest(source, addr, pos)
            kind = 2 if target in DATA else 4 if target in (RESUME, ERROR) else 9
            require(target == fields[pos] and kind == r['kind'], 'operand')
            if r['addend'] != -4:
                section = '.data.rel.ro' if kind == 2 else '.text'
                require(kind != 9 and build.secs[section]['addr']+r['addend']+4 == linked,
                        'section addend')
            require(sites.setdefault(target, linked) == linked, 'inconsistent referent')
            edge = dict(offset=pos, target=target, source=linked)
            if target in IMPORTS:
                require(node.slots[target] == build.slots[linked] == IMPORTS[target], 'import')
                edge['name'] = IMPORTS[target]
            elif target in CALLS:
                va, role = CALLS[target]
                a = build.slots[linked]
                require(node.slots[target] == va and role in funcs[a][0], 'GOT call')
                edge.update(target_body=va, source_body=a)
                if va not in additional:
                    h = body(a)
                    n = node.read(va, node.fdes[va]['end']-va)
                    b = bytes.fromhex(h['source_hex'])
                    h.update(target_length=len(n), target_sha256=bp.digest(n))
                    if len(n) == len(b):
                        h['comparison'] = bp.compare(b, n, h['relocations'])
                    additional[va] = h
            elif target in DATA:
                edge.update(value=DATA[target], target_ptr=constant(node, target, DATA[target]),
                            source_ptr=constant(build, linked, DATA[target]))
            elif target == RESUME:
                edge.update(target_import=node.unwind(target), source_import=build.unwind(linked))
            else:
                require(target == ERROR and linked == helpers[OUTER]['source'], 'drop alias')
            edges.append(edge)

        def accepts(buf):
            return (all(dest(buf, start, p) == t for p, t in fields.items())
                    and bp.compare(source, buf, masks)['relocation_qualified'])

        require(accepts(native), 'unmasked difference')
        for i in range(size):
            require(not accepts(native[:i]+bytes([native[i] ^ 1])+native[i+1:]), 'mutation')
        info = cfi(node, start)
        lsda = node.read(node.fdes[start]['lsda'], lsda_size)
        require(info == cfi(build, addr) and lsda == build.read(build.fdes[addr]['lsda'], lsda_size),
                'exception metadata')
        entry.update(start=start, end=start+size, target_hex=native.hex(), cfi=info,
                     lsda_hex=lsda.hex(), bindings=edges, rejected_flips=size,
                     comparison=bp.compare(source, native, masks))
        print(hex(start), size, entry['comparison']['raw_equal_bytes'], 'raw,',
              len(masks), 'fields,', len(info['sites']), 'LSDA rows,', size, 'flips rejected')
        return entry

    flush = dest(code, row['source_va'], 662)
    require(flush == helpers[FLUSH]['source'], 'drain edge')
    rows = [check(FLUSH, flush, FIELDS, 346, 48)]
    for start in (ERROR, OUTER):
        rows.append(check(start, sites[ERROR], DROPS, 209, 14))
    require(len(set(sites.values())) == len(sites), 'collapsed operands')
    require(node.read(ERROR, 209) != node.read(OUTER, 209), 'distinct native bodies')
    return dict(target_sha256=SHA, drain=row, drain_hex=code.hex(), table=helpers[0x476be20],
                other_drain_extents=[[t, h['target_length'], h['source_length']]
                                     for t, h in helpers.items() if t not in (FLUSH, OUTER, 0x476be20)],
                comparisons=rows, downstream=additional)


if __name__ == '__main__':
    node = Image(ROOT/'artifacts/node/115/hl-node')
    print('RE-012 #115', SHA)
    for d in ('flush-a', 'flush-b'):
        print(d)
        result = replay(node, Image(ROOT/'work'/d/'target/release/report-rows'))
        raw = (json.dumps(result, indent=2, sort_keys=True)+'\n').encode()
        path = HERE/'records.json'
        if sys.argv[1:] == ['--write'] and d == 'flush-a':
            path.write_bytes(raw)
        require(path.read_bytes() == raw, 'link replay differs')
