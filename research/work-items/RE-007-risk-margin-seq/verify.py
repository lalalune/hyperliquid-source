"""Static RE-007 comparison of rmp-serde collect_seq over borrowed margin rows."""
import io
import json
import os
from pathlib import Path
import runpy
import struct
import subprocess
import sys
import tempfile

import capstone
import elftools
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
pair = runpy.run_path('research/work-items/RE-007-risk-margin-pair/verify.py')
tier, require, sha, decode, compare, NODE = (pair[k] for k in
    ('tier', 'require', 'sha', 'decode', 'compare', 'NODE'))
START, SIZE = 0x2231320, 1095
ARRAY = (0x25e7940, 713, '15write_array_len', '14FallibleWriter')
# PLT32 direct destinations, except for the jump stub handled separately.
DIRECT = {
    170: ARRAY, 608: (0x25e7940, 713, '18fallback_array_len', '14FallibleWriter'), 732: ARRAY,
    521: (0x238ba20, 548, '4Iterm', '11MarginTable', 'Iterator4next'),
    655: (0x2290d80, 320, '5implsTRmR', '11MarginTable', '5alloc3vec3Vech'),
    797: (0x25e9c70, 658, '10write_uint', '14FallibleWriter'),
    821: (0x274e5a0, 850, '11MarginTable', '9Serialize9serialize', '14FallibleWriter'),
    846: (0x22997f0, 489, '14SerializeTuple3end', '14FallibleWriter'),
    905: (0x227e2e0, 446, '12SerializeSeq3end', '14FallibleWriter'),
}
FREE = (0x64df4a0, 0x635de30, '_rjem_sdallocx')
GOT = {213: (0x64df480, 0x6355830, '_rjem_malloc'), 982: FREE, 1083: FREE,
       1034: (0x64df520, 0x1681da0, 'panic_const_add_overflow'),
       1052: (0x64df498, 0x141e264, 'raw_vec12handle_error')}
LOCATION = 0x642c1e0
PLT = 0x63f0a50
SOURCE = b'rmp-serde/src/encode.rs'


def rules(path, addr):
    output = subprocess.check_output(['readelf', '-wF', path], text=True)
    key = f' pc={addr:016x}..{addr+SIZE:016x}'
    require(output.count(key) == 1, 'ambiguous FDE')
    rows = output.split(key)[1].strip().split('\n\n')[0].splitlines()
    return [rows[0].split(), *[[int(x, 16)-addr, *rest] for x, *rest in map(str.split, rows[1:])]]


def relocations(elf, idx):
    tab, = (t for t in elf.iter_sections() if t['sh_type'] == 'SHT_RELA' and t['sh_info'] == idx)
    for r in tab.iter_relocations():
        sym = elf.get_section(tab['sh_link']).get_symbol(r['r_info_sym'])
        yield r, sym


def location(elf, idx):
    data = elf.get_section(idx).data()
    ptr, length, line, col = struct.unpack('<QQII', data)
    (r, sym), = relocations(elf, idx)
    require((r['r_offset'], r['r_info_type'], ptr) == (0, 1, 0), 'source pointer')
    start = r['r_addend'] + sym['st_value']
    path = elf.get_section(sym['st_shndx']).data()[start:start+length]
    require(path.endswith(SOURCE) and (line, col) == (525, 17), 'source Location')
    return [length, line, col]


def build(stage):
    with tempfile.TemporaryDirectory(dir='work') as tmp:
        out = Path(tmp).resolve()
        pair['prepare'](out, 0)
        main = out / 'src/main.rs'
        entry = '    black_box(rmp_serde::to_vec::<Tables> as fn(&Tables) -> _);'
        main.write_text(main.read_text().replace('fn main() {', 'fn main() {\n' + entry)
                        + (HERE / 'rows.rs').read_text())
        enc = out / SOURCE.decode()
        s = enc.read_text()
        if stage >= 1:
            pos = s.index('fn end(self)', s.index('SerializeTuple for Tuple<'))
            s = s[:pos] + '#[inline(never)] ' + s[pos:]
        if stage >= 2:
            pos = s.index('fn from(se:', s.index('for UnknownLengthCompound {'))
            s = s[:pos] + '#[inline(always)] ' + s[pos:]
        require(s.splitlines()[524].strip() == 'buf.elem_count += 1;', 'source line')
        if stage >= 2:
            # Keep just the byte-mode fallback header call out of line.
            site = 'encode::write_array_len(&mut self.se.wr, self.len)?;'
            require(site in s, 'byte fallback')
            s = s.replace(site, site.replace('write_array_len', 'fallback_array_len'), 1)
            header = out / 'rmp/src/encode/mod.rs'
            with header.open('a') as stream:
                stream.write('''
#[inline(never)]
pub fn fallback_array_len<W: RmpWrite>(wr: &mut W, len: u32) -> Result<Marker, ValueWriteError<W::Error>> {
    write_array_len(wr, len)
}
''')
        enc.write_text(s)
        env = dict(os.environ, CARGO_HOME=str(out/'home'), CARGO_TARGET_DIR=str(out/'target'),
                   CARGO_INCREMENTAL='0', CARGO_BUILD_JOBS='2', RUSTFLAGS=tier['FLAGS'])
        env.pop('CARGO_ENCODED_RUSTFLAGS', None)
        p = subprocess.run(tier['CMD'], cwd=out, env=env, text=True, capture_output=True)
        require(p.returncode == 0, p.stderr)
        matches, defs, helpers = [], {}, {}
        for obj in (out/'target/release/deps').glob('risk_margin_table_serde-*.rcgu.o'):
            data = obj.read_bytes()
            if not data.startswith(b'\x7fELF'):
                continue
            elf = ELFFile(io.BytesIO(data))
            for sym in elf.get_section_by_name('.symtab').iter_symbols():
                if sym['st_info']['type'] != 'STT_FUNC' or not sym['st_size']:
                    continue
                defs[sym.name] = sym['st_size']
                if sym['st_size'] in (5, 713, 446, 850):
                    helpers[sym.name] = (elf, sym['st_shndx'])
                if all(k in sym.name for k in ('11collect_seq', '4Rows', '14FallibleWriter')):
                    matches.append((obj, elf, sym))
        (obj, elf, sym), = matches
        body = elf.get_section(sym['st_shndx']).data()
        require(sym['st_value'] == 0 and len(body) == sym['st_size'], 'symbol range')
        print('stage', stage, len(body), sha(body), flush=True)
        if stage < 2:
            return
        rels, sizes = [], {}
        for r, dst in relocations(elf, sym['st_shndx']):
            require(dst['st_value'] == 0, 'symbol offset')
            name = dst.name or elf.get_section(dst['st_shndx']).name
            off = r['r_offset']
            if off == 1028:
                loc = location(elf, dst['st_shndx'])
            if off in DIRECT:
                sizes[off] = defs[name.removeprefix('.text.')]
            rels.append(dict(offset=off, width=4, kind=r['r_info_type'],
                             addend=r['r_addend'], symbol=name))
        report = check_helpers(helpers, rels)
        joint = check_pair(elf, rels, body) if stage == 2 else None
        table = elf.get_section_by_name('.gcc_except_table.' + sym.name).data()
        return sym.name, body, rels, sizes, rules(obj, 0), table, loc, joint, report


def check_helpers(helpers, rels):
    names = {r['offset']: r['symbol'].removeprefix('.text.') for r in rels}
    require(names[170] == names[732], 'shared header')
    elf, idx = helpers[names[608]]
    jump = elf.get_section(idx).data()
    (r, dst), = relocations(elf, idx)
    require(jump == bytes.fromhex('e900000000') and
            (r['r_offset'], r['r_info_type'], r['r_addend'], dst.name, dst['st_value']) ==
            (1, 4, -4, names[170], 0), 'array forwarding jump')
    report = dict(target_sha256=tier['SHA'], forwarding=dict(body=jump.hex(), symbol=dst.name,
                  offset=1, kind=4, addend=-4), helpers=[])
    with NODE.open('rb') as raw:
        text = ELFFile(raw).get_section_by_name('.text')
        for pos in (170, 821, 905):
            start, length, *_ = DIRECT[pos]
            elf, idx = helpers[names[pos]]
            code = elf.get_section(idx).data()
            require(len(code) == length, 'helper extent')
            fields = [dict(offset=r['r_offset'], width=4, kind=r['r_info_type'],
                           addend=r['r_addend'], symbol=d.name or elf.get_section(d['st_shndx']).name)
                      for r, d in relocations(elf, idx)]
            raw.seek(text['sh_offset'] + start - text['sh_addr'])
            target_body = raw.read(length)
            result = compare(code, target_body, fields)
            require(result['relocation_qualified'], 'helper code')
            report['helpers'].append(dict(start=hex(start), symbol=names[pos], source_sha256=sha(code),
                target_sha256=sha(target_body), comparison=result, relocations=fields))
    return report


def check_pair(elf, rels, body):
    # The sequence refers to the pair through a local section relocation.
    field, = (r for r in rels if r['offset'] == 655)
    require(body[654:659] == bytes.fromhex('e800000000'), 'joint call')
    idx = elf.get_section_index(field['symbol'])
    sym, = (s for s in elf.get_section_by_name('.symtab').iter_symbols()
            if s['st_shndx'] == idx and s['st_info']['type'] == 'STT_FUNC')
    require(sym['st_value'] == 0 and sym['st_size'] == 320, 'joint extent')
    code = elf.get_section(idx).data()
    require(code == (pair['HERE'] / 'pair.bin').read_bytes(), 'joint body')
    rows = []
    previous = json.loads((pair['HERE'] / 'records.json').read_bytes())
    for (r, dst), prior in zip(relocations(elf, idx), previous['relocations'], strict=True):
        name = dst.name or elf.get_section(dst['st_shndx']).name
        off = r['r_offset']
        require((off, r['r_info_type'], r['r_addend'], dst['st_value']) ==
                (prior['offset'], 4, -4, 0), 'joint relocation')
        hints = pair['SITES'][off][2:]
        if off == 84:
            hints = ('18fallback_array_len', '5alloc3vec3Vech')
        require(all(h in name for h in hints), 'joint role')
        rows.append(dict(offset=off, symbol=name, kind=4, addend=-4))
    return dict(sha256=sha(code), relocations=rows)


def target():
    data = NODE.read_bytes()
    require(sha(data) == tier['SHA'], 'target digest')
    elf = ELFFile(io.BytesIO(data))
    fdes = {r['start']: r for r in tier['eh_frame_records'](data)[1]}

    def read(va, n):
        sec, = (s for s in elf.iter_sections() if s['sh_addr'] <= va and
                va + n <= s['sh_addr'] + s['sh_size'] and s['sh_flags'] & 2)
        offset = va - sec['sh_addr'] + sec['sh_offset']
        return data[offset:offset+n]

    require(fdes[START]['end'] == START + SIZE and fdes[START]['lsda'] == 0x20509c, 'FDE')
    print('FDE', fdes[START])
    for dest, length, *_ in DIRECT.values():
        require(fdes[dest]['end'] == dest + length, 'callee FDE')
    caller = 0x2923f90
    require(fdes[caller]['end'] == 0x292426e, 'caller FDE')
    calls = [i for i in decode(read(caller, 0x292426e-caller), caller)
             if i.mnemonic == 'call' and i.operands[0].type == capstone.CS_OP_IMM
             and i.operands[0].imm == START]
    require([i.address for i in calls] == [0x29241ac], 'incoming')
    print('caller', hex(caller), hex(calls[0].address), calls[0].bytes.hex())
    wanted = {addr: dest for addr, dest, _ in GOT.values()}
    wanted[LOCATION] = 0x43ec7e
    dynamic = {r['r_offset']: r for r in elf.get_section_by_name('.rela.dyn').iter_relocations()
               if r['r_offset'] in wanted}
    for addr, dest in wanted.items():
        r = dynamic[addr]
        require((r['r_info_type'], r['r_info_sym'], r['r_addend']) == (8, 0, dest), 'RELATIVE')
        print('RELATIVE', hex(addr), hex(dest))
    require(read(LOCATION, 24) == struct.pack('<QQII', 0, 61, 525, 17)
            and read(0x43ec7e, 61).endswith(SOURCE), 'target Location')
    require(read(PLT, 6) == bytes.fromhex('ff2522d70f00'), 'PLT')
    plt = elf.get_section_by_name('.rela.plt')
    jump, = (r for r in plt.iter_relocations() if r['r_offset'] == PLT + 6 + 0xfd722)
    require(jump['r_info_type'] == 7 and jump['r_addend'] == 0 and
            elf.get_section(plt['sh_link']).get_symbol(jump['r_info_sym']).name == '_Unwind_Resume', 'import')
    lsda = read(0x20509c, 33)
    require(lsda[:4] == bytes.fromhex('ffff011d'), 'LSDA header')
    return read(START, SIZE), lsda


def inspect(node, body, rels):
    require(len(node) == len(body) == SIZE, 'extent')
    require([r['offset'] for r in rels] == sorted([*DIRECT, *GOT, 1028, 1091]), 'fields')
    ins = {i.address: i for i in decode(body, 0)}
    rows = []
    for r in rels:
        pos = r['offset']
        if pos in DIRECT:
            dest, _, *parts = DIRECT[pos]
            op, kind = b'\xe8', 4
        elif pos in GOT:
            dest, _, *parts = GOT[pos]
            op, kind = b'\xff\x15', 9
        elif pos == 1028:
            dest, parts, op, kind = LOCATION, ['.data.rel.ro.'], b'\x48\x8d\x3d', 2
        else:
            dest, parts, op, kind = PLT, ['_Unwind_Resume'], b'\xe8', 4
        require((r['kind'], r['addend'], r['width']) == (kind, -4, 4)
                and all(x in r['symbol'] for x in parts), 'symbol or RELA')
        begin = pos-len(op)
        require(ins[begin].bytes == op + bytes(4), 'source field')
        require(node[begin:pos] == op and
                START + pos + 4 + struct.unpack_from('<i', node, pos)[0] == dest, 'binding')
        rows.append(dict(site=hex(START+begin), bytes=node[begin:pos+4].hex(), destination=hex(dest)))
    comp = compare(body, node, rels)
    require(comp['relocation_qualified'] and comp['non_relocation_bytes'] == 1031, 'unmasked')
    require(sum(i.mnemonic == 'call' for i in decode(node, START)) == 15, 'call count')
    return rows, comp


def main():
    print('RE-007 risk node #115', tier['SHA'], capstone.__version__, elftools.__version__)
    print(subprocess.check_output(['rustc', '+1.95.0', '-vV'], text=True).strip())
    print(subprocess.check_output(['readelf', '--version'], text=True).splitlines()[0])
    print(tier['FLAGS'], *tier['CMD'])
    node, lsda = target()
    if '--variants' in sys.argv:
        build(0)
        build(1)
    first = build(2)
    require(first == build(2), 'repeat build')
    sym, body, rels, sizes, cfi, table, loc, joint, report = first
    require(cfi == rules(NODE, START), 'CFI')
    require(table[:33] == lsda and not any(table[33:]), 'LSDA')
    print('CFI rows', len(cfi)-1, 'LSDA', lsda.hex(), 'object padding', len(table)-33)
    print('source Location', loc, 'target [61, 525, 17]')
    bound, result = inspect(node, body, rels)
    print('joint pair', joint['sha256'])
    for row in report['helpers']:
        print('helper', row['start'], row['comparison']['raw_equal_bytes'],
              row['comparison']['bytes'], len(row['relocations']))
    print('target', sha(node), node.hex())
    print('source', sym, sha(body))
    print(result)
    reject, flip = tier['reject'], tier['flip']
    for r, row in zip(rels, bound):
        pos = r['offset']
        if pos in DIRECT:
            row.update(source_size=sizes[pos], target_size=DIRECT[pos][1])
        print(pos, row)
        reject('binding', inspect, flip(node, pos), body, rels)
    reject('extent', inspect, node[:-1], body, rels)
    reject('fields', inspect, node, body, rels[:-1])
    reject('symbol or RELA', inspect, node, body, [dict(rels[0], addend=0), *rels[1:]])
    for pos in (29, 86, 467, 512, 1024):
        reject('unmasked', inspect, flip(node, pos), body, rels)
    print('Rejected 16 destination flips, truncation, missing field, bad addend and five non-field flips')
    record = dict(target_sha256=tier['SHA'], start=START, end=START+SIZE, symbol=sym,
                  target_body_sha256=sha(node), source_body_sha256=sha(body), comparison=result,
                  relocations=rels, bindings=bound, joint_pair=joint, cfi=cfi, lsda=lsda.hex())
    for name, data in [('sequence.bin', body),
                       ('helpers.json', (json.dumps(report, indent=2, sort_keys=True)+'\n').encode()), ('records.json', (json.dumps(record, indent=2, sort_keys=True)+'\n').encode())]:
        path = HERE / name
        if '--write' in sys.argv:
            path.write_bytes(data)
        require(path.read_bytes() == data, name)
        print(name, sha(data))


if __name__ == '__main__':
    main()
