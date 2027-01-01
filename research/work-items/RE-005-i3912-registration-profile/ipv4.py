"""Trace the NodeIp call, including the buffered tuple and the variable octet formatter."""
import argparse
import json
from pathlib import Path
import struct
import subprocess

from elftools.elf.elffile import ELFFile

import growth as g

c = g.c
require = c.require
HERE = g.address.HERE
FORMAT, END, BIN, ARRAY = 0x50a3340, 0x5325140, 0x57cf350, 0x57cee80
DIGITS, PANIC, FREE, ONE, RESUME = 0x91b2fc, 0x64df620, 0x64df4a0, 0x64df688, 0x63f0a50
BYTE_GROW, FINISH = 0x141e080, 0x141e0e0
LOC = {0x64a0d80: 773, 0x64a0d98: 774, 0x64a0db0: 775, 0x64a0d50: 779, 0x64a0d38: 783, 0x64a0d68: 780}
SLOTS = {**g.SLOTS, PANIC: (0x1680cbf, 'panic_bounds_check'), FREE: (0x635de30, '_rjem_sdallocx'),
         ONE: (BYTE_GROW, 'RawVechE8grow_one')}
DEST = {
    g.V4: [DIGITS, ONE, DIGITS, g.UINT, g.UINT, ONE, g.UINT, g.UINT, FREE, ONE, ONE, END,
           FORMAT, FORMAT, FORMAT, c.TEXT, c.RESERVE, FREE, RESUME],
    FORMAT: [DIGITS, DIGITS] + [d for loc in LOC for d in (loc, PANIC)],
    END: [BIN, ARRAY, g.COPY, FREE, FREE, c.RESERVE, FREE, RESUME],
    BIN: [g.MARK] + [c.RESERVE]*4,
    ARRAY: [g.MARK] + [c.RESERVE]*3,
    BYTE_GROW: [FINISH, g.ERROR],
    FINISH: [0x64df588, 0x64df480],
}
ROLES = {FORMAT: '9format_u8', END: 'SerializeTuple$GT$3end', BIN: 'write_bin_len',
         ARRAY: 'write_array_len', FINISH: '11finish_grow', g.COPY: 'memcpy', RESUME: '_Unwind_Resume'}


def location(obj, symbol, im, rel, dest):
    sec = obj.get_section(symbol['st_shndx'])
    ptr, = obj.get_section_by_name('.rela' + sec.name).iter_relocations()
    require(symbol['st_value'] == 0 and (ptr['r_offset'], ptr['r_info_type'], ptr['r_addend']) == (0, 1, 0),
            'Location path relocation')
    path = obj.get_section_by_name('.symtab').get_symbol(ptr['r_info_sym'])
    size, y, x = struct.unpack('<QII', sec.data()[8:])
    require(obj.get_section(path['st_shndx']).data()[path['st_value']:][:size] == b'profile/main.rs'
            and (y, x) == (LOC[dest]-693, 9), 'generated location')
    require(rel[dest] == 0x446ecd and im.at(rel[dest], 65).endswith(b'/serde_core/src/ser/impls.rs')
            and struct.unpack('<QII', im.at(dest+8, 16)) == (65, LOC[dest], 9), 'target location')
    return dict(target_line=LOC[dest], generated_line=y, column=x)


def collect(im, rel, folder, apart=False):
    doc, old = g.collect(im, rel, folder, ipv4_size=995)
    require(old == (HERE/'growth.bin').read_bytes(), 'growth bodies')
    fs = c.extract(folder)
    names = {row['start']: row['symbol'] for row in doc['growth']}
    names[g.V4] = next(row for row in doc['growth'] if row['start'] == g.IP)['edges'][0]['symbol']
    data, rows = bytearray(), []
    for va, targets in DEST.items():
        if apart and va == BIN:
            lengths = [len(fs[names[a]][1]) for a in (BIN, ARRAY)]
            require(lengths == [548, 488], 'separate modules')
            return bytes(data)
        name = names[va]
        path, code, refs = fs[name]
        masks = [m for m, _ in refs]
        stats = c.compare(code, im.body(va), masks)
        require(stats['relocation_qualified'] and len(code) == im.ends[va]-va, 'comparison')
        edges = []
        with path.open('rb') as f:
            obj = ELFFile(f)
            for (mask, sym), (m, (kind, value)), dst in zip(c.operands(obj, name), refs, targets, strict=True):
                off = m['offset']
                k = 2 if dst in LOC or dst == DIGITS else 9 if dst in SLOTS or dst == g.COPY else 4
                require(mask == m == dict(offset=off, width=4, kind=k, addend=-4)
                        and code[off:off+4] == bytes(4) and im.operand(va, off) == dst, 'relocation')
                edge = dict(destination=dst)
                if dst == DIGITS:
                    table = b''.join(b'%02d' % i for i in range(100))
                    require(kind == 'bytes' and bytes.fromhex(value) == im.at(dst, 200) == table, 'digits')
                    edge.update(sha256=c.digest(table))
                elif dst in LOC:
                    require(kind == 'data', 'Location')
                    edge.update(location(obj, sym, im, rel, dst))
                else:
                    op = b'\xff\x15' if k == 9 else b'\xe8'
                    require(code[off-len(op):off] == op and kind == 'symbol' and sym.name == value, 'call')
                    edge.update(symbol=value)
                    if dst in SLOTS:
                        address, role = SLOTS[dst]
                        require(rel[dst] == address and role in value, 'GOT')
                        edge.update(resolved=address)
                        if dst == ONE:
                            require(names.setdefault(BYTE_GROW, value) == value, 'grow_one')
                    elif dst == g.MARK:
                        # Different LLVM copies are allowed only for this relocation-free leaf.
                        require('marker6Marker5to_u8' in value and not fs[value][2] and
                                fs[value][1] == fs[names[dst]][1] == im.body(dst), 'marker copy')
                        edge.update(same_symbol=value == names[dst])
                    else:
                        if dst in ROLES:
                            require(ROLES[dst] in value, 'callee role')
                        require(names.setdefault(dst, value) == value, 'shared callee')
                edges.append(edge)
        rows.append(dict(start=va, end=im.ends[va], symbol=name, offset=len(data),
                         object_sha256=c.digest(path.read_bytes()), source_sha256=c.digest(code),
                         target_sha256=c.digest(im.body(va)), comparison=stats, relocations=masks, edges=edges))
        data.extend(code)
    return dict(target_sha256=c.R.SHA, node_ip=names[g.IP], records=rows), bytes(data)


def finish_frame(path, name):
    # alloc contains two 130-byte FDEs. Select by initial_location relocation.
    with path.open('rb') as f:
        obj = ELFFile(f)
        syms = obj.get_section_by_name('.symtab')
        fn, = syms.get_symbol_by_name(name)
        ptr, = [r for r in obj.get_section_by_name('.rela.eh_frame').iter_relocations()
                if syms.get_symbol(r['r_info_sym'])['st_shndx'] == fn['st_shndx']]
        require((ptr['r_info_type'], ptr['r_addend'], ptr['r_offset']) == (2, 0, 0x9c), 'FDE')
    glue = c.frame.load('RE-005-node115-error-drop-glue', 'check.py')
    source = glue.sh('readelf', '-wF', str(path))
    block, = [s for s in source.split('\n\n') if s.strip().startswith('00000094 ') and ' FDE ' in s]
    rows, = glue.fde_rows(block+'\n\n', 0, 130)
    require(any(r != rows for r in glue.fde_rows(source, 0, 130)), 'same-length negative')
    with subprocess.Popen(['readelf', '-wF', c.R.NODE], stdout=subprocess.PIPE, text=True) as proc:
        target = []
        for line in proc.stdout:
            if 'pc=000000000141e0e0..000000000141e162' in line or (target and target[-1].strip()):
                target.append(line)
        require(proc.wait() == 0, 'target CFI')
    require(glue.fde_rows(''.join(target), FINISH, FINISH+130) == [rows], 'finish CFI')
    print(hex(FINISH), len(rows)-1, 'equal CFI rows. Other 130-byte FDE differs.')
    print(glue.lsda(str(path), name, FINISH))


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('folders', nargs=3, type=Path)
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    require(len({d.resolve() for d in args.folders}) == 3, 'distinct builds')
    first, second, apart = args.folders
    im = c.R.Image(c.R.NODE.read_bytes())
    print('Linux x86-64 node #115', c.R.SHA)
    rel = g.dynamic()
    with c.R.NODE.open('rb') as f:
        obj = ELFFile(f)
        table = obj.get_section_by_name('.rela.plt')
        r, = [r for r in table.iter_relocations() if r['r_offset'] == 0x64ee178]
        require(r['r_info_type'] == 7 and obj.get_section(table['sh_link']).get_symbol(r['r_info_sym']).name
                == '_Unwind_Resume' and im.at(RESUME, 2) == b'\xff\x25'
                and im.operand(RESUME, 2) == r['r_offset'], 'resume PLT')
    doc, raw = collect(im, rel, first)
    require(collect(im, rel, second) == (doc, raw), 'repeat')
    require(collect(im, rel, apart, True) == raw[:995+290+324], 'separate module prefix')
    print('Repeat equal. Separate modules retain first three bodies. Length writers 548/349 and 488/291.')
    fs = c.extract(first)
    c.FIELDS.update(DEST)
    for row in doc['records']:
        va = row['start']
        path, code, _ = fs[row['symbol']]
        c.mutate(im, row, code)
        if va == FINISH:
            finish_frame(path, row['symbol'])
        else:
            c.frame.unwind(im, path, row['symbol'], va)
        print(hex(va), hex(im.ends[va]), len(code), 'raw', row['comparison']['raw_equal_bytes'],
              'fixed', row['comparison']['non_relocation_bytes'], 'extent and XOR controls passed')
        for mask, edge in zip(row['relocations'], row['edges'], strict=True):
            print(mask['offset'], hex(edge['destination']), hex(edge['resolved']) if 'resolved' in edge
                  else c.R.short(edge['symbol']) if 'symbol' in edge else edge.get('target_line', 'digit pairs'))
    for key, content in [('ipv4.bin', raw), ('ipv4.json', (json.dumps(doc, indent=2, sort_keys=True)+'\n').encode())]:
        path = HERE/key
        if args.write:
            path.write_bytes(content)
        require(path.read_bytes() == content, key)
        print(key, c.digest(content))


if __name__ == '__main__':
    main()
