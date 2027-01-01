"""Validate the registration writers' shared allocation path in their own objects."""
import argparse
import json
import subprocess
from pathlib import Path

from elftools.elf.elffile import ELFFile

import address

c = address.c
require = c.require
IP, UINT, GROW = 0x5a2fe40, 0x57cfd20, 0x5963650
V4, COPY, ERROR = 0x50a2c50, 0x64df508, 0x64df498
BOOL, MARK = 0x52f0010, 0x57d0b20
FIELDS = {
    BOOL: [MARK, c.RESERVE],
    MARK: [],
    IP: [V4] + [c.RESERVE]*3,
    c.TEXT: [COPY] + [c.RESERVE]*8,
    UINT: [c.RESERVE]*9,
    c.RESERVE: [ERROR, GROW, ERROR],
    GROW: [0x64df580, 0x64df588, 0x64df590, 0x64df480],
}
SLOTS = {
    ERROR: (0x141e264, 'raw_vec12handle_error'),
    0x64df580: (0x635a790, '_rjem_rallocx'),
    0x64df588: (0x635a7a0, '_rjem_realloc'),
    0x64df590: (0x63577f0, '_rjem_mallocx'),
    0x64df480: (0x6355830, '_rjem_malloc'),
}


def dynamic():
    with c.R.NODE.open('rb') as fh:
        obj = ELFFile(fh)
        rela = obj.get_section_by_name('.rela.dyn')
        symbols = obj.get_section(rela['sh_link'])
        records = {r['r_offset']: r for r in rela.iter_relocations()}
        slot = records[COPY]
        require(slot['r_info_type'] == 6 and slot['r_addend'] == 0 and
                symbols.get_symbol(slot['r_info_sym']).name == 'memcpy', 'memcpy GLOB_DAT')
        return {k: r['r_addend'] for k, r in records.items() if r['r_info_type'] == 8}


def collect(im, rel, folder, control=False, *, ipv4_size=1213):
    doc, digits = address.collect(im, rel, folder, boolean=True)
    require(digits == (address.HERE/'address.bin').read_bytes(), 'hex writer changed')
    names = {edge['destination']: edge['symbol'] for row in doc['callers']
             for edge in row['edges'] if 'symbol' in edge}
    fs = c.extract(folder)
    data = bytearray()
    rows = []
    for va, targets in FIELDS.items():
        name = names[va]
        objpath, code, refs = fs[name]
        target = im.body(va)
        if control and va == GROW:
            require((len(code), len(target)) == (206, 233), 'alignment control')
            return code
        masks = [m for m, _ in refs]
        stats = c.compare(code, target, masks)
        require(stats['relocation_qualified'] and len(target) == im.ends[va]-va, 'body')
        with objpath.open('rb') as fh:
            obj = ELFFile(fh)
            if va == MARK:
                fn, = obj.get_section_by_name('.symtab').get_symbol_by_name(name)
                sec = obj.get_section(fn['st_shndx'])
                require(fn['st_info']['type'] == 'STT_FUNC' and fn['st_value'] == 0
                        and fn['st_size'] == len(code) and sec.data() == code and not masks
                        and obj.get_section_by_name('.rela' + sec.name) is None, 'marker section')
            else:
                require([m for m, _ in c.operands(obj, name)] == masks, 'function section')
        edges = []
        for (m, (kind, sym)), dest in zip(refs, targets, strict=True):
            off = m['offset']
            indirect = dest in SLOTS or dest == COPY
            op = b'\xff\x15' if indirect else b'\xe8'
            require(kind == 'symbol' and code[off-len(op):off] == op and
                    code[off:off+4] == bytes(4) and im.operand(va, off) == dest and
                    m == dict(offset=off, kind=9 if indirect else 4, width=4, addend=-4), 'operand')
            require(names.setdefault(dest, sym) == sym, 'inconsistent symbol')
            edge = dict(destination=dest, symbol=sym)
            if dest in SLOTS:
                resolved, role = SLOTS[dest]
                require(rel[dest] == resolved and (role in sym if dest == ERROR else role == sym), 'slot')
                edge.update(resolved=resolved)
            elif dest == COPY:
                require(sym == 'memcpy', 'copy symbol')
            elif dest == V4:
                require(('Ipv4Addr$GT$9serialize' in sym or 'ip..Ipv4Addr$u20$as' in sym) and
                        (len(fs[sym][1]), len(im.body(V4))) == (ipv4_size, 995), 'IPv4 extent')
                edge.update(compiled=ipv4_size, target=995)
            elif dest == MARK:
                require('marker6Marker5to_u8' in sym, 'marker conversion')
            elif dest == GROW:
                require('RawVecInner' in sym and '11finish_grow' in sym, 'growth symbol')
            else:
                require(dest == c.RESERVE and 'do_reserve_and_handle' in sym, 'reserve')
            edges.append(edge)
        rows.append(dict(start=va, end=im.ends[va], source_offset=len(data), symbol=name,
                         object_sha256=c.digest(objpath.read_bytes()), source_sha256=c.digest(code),
                         target_sha256=c.digest(target), comparison=stats, relocations=masks, edges=edges))
        data.extend(code)
    doc['growth'] = rows
    return doc, bytes(data)


def leaf_frame(path, name):
    # A leaf can have an empty FDE program. Check the inherited row explicitly.
    for binary, start in [(path, 0), (c.R.NODE, MARK)]:
        key = f'FDE cie=00000000 pc={start:016x}..{start+78:016x}'
        found = False
        with subprocess.Popen(['readelf', '-wF', binary], stdout=subprocess.PIPE, text=True) as proc:
            for line in proc.stdout:
                if line.startswith('00000000 ') and ' CIE ' in line:
                    require('CIE "zR" cf=1 df=-8 ra=16' in line and
                            next(proc.stdout).split() == ['LOC', 'CFA', 'ra'] and
                            next(proc.stdout).split() == ['0000000000000000', 'rsp+8', 'c-8'], 'leaf CIE')
                    found = True
                if key in line:
                    require(found and not next(proc.stdout).strip(), 'empty leaf FDE')
                    break
            else:
                raise ValueError('missing marker frame')
            for _ in proc.stdout:
                pass
            require(proc.wait() == 0, 'frame dump')
    print(hex(MARK), '0 CFI changes, inherited CFA rsp+8, return address CFA-8')
    glue = c.frame.load('RE-005-node115-error-drop-glue', 'check.py')
    print(glue.lsda(str(path), name, MARK))


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('folders', nargs=4, type=Path)
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    require(len({p.resolve() for p in args.folders}) == 4, 'distinct directories')
    first, second, control, marker = args.folders
    im = c.R.Image(c.R.NODE.read_bytes())
    rel = dynamic()
    print('Linux x86-64 node #115', c.R.SHA)
    doc, data = collect(im, rel, first)
    require(collect(im, rel, second) == (doc, data), 'repeat')
    smaller = collect(im, rel, control, True)
    print('align(32) repeats. align(16) finish_grow 206 vs 233', c.digest(smaller))
    rows, _ = c.measure(im, c.extract(marker), address=True)
    edge, = [e for e in rows[0]['edges'] if e['destination'] == BOOL]
    require(edge['compiled'] == 103, 'marker-only control')
    print('IPv4 serializer 1213 vs 995. Marker-only control 103 vs 112.', edge['compiled_sha256'])
    c.FIELDS.update(FIELDS)
    fs = c.extract(first)
    for row in doc['growth']:
        va = row['start']
        path, code, _ = fs[row['symbol']]
        c.mutate(im, row, code)
        if va == MARK:
            leaf_frame(path, row['symbol'])
        else:
            c.frame.unwind(im, path, row['symbol'], va)
        print(hex(va), hex(row['end']), len(code), 'raw', row['comparison']['raw_equal_bytes'],
              'fixed', row['comparison']['non_relocation_bytes'], 'mutation and extent controls passed')
        for mask, edge in zip(row['relocations'], row['edges'], strict=True):
            print(mask['offset'], hex(edge['destination']), hex(edge['resolved'])
                  if 'resolved' in edge else c.R.short(edge['symbol']))
    for key, content in [('growth.bin', data), ('growth.json', (json.dumps(doc, indent=2, sort_keys=True)+'\n').encode())]:
        path = address.HERE/key
        if args.write:
            path.write_bytes(content)
        require(path.read_bytes() == content, key)
        print(key, c.digest(content))


if __name__ == '__main__':
    main()
