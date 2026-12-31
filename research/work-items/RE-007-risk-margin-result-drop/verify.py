"""RE-007 #3916. Static #115 MarginTableSerde Result cleanup and parent landing pads."""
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
seq = runpy.run_path('research/work-items/RE-007-risk-clearinghouse-seq-read/verify.py')
tier, pair, require, sha, compare, decode, NODE = (seq[k] for k in
    ('tier', 'pair', 'require', 'sha', 'compare', 'decode', 'NODE'))
VA, SIZE = 0x3008c40, 125
TABLE, IO, FREE = 0x656648, 0x3025e80, 0x64df4a0
PARENT = 0x3349dc0
FIELDS = [(25, 2, TABLE), (44, 4, IO), (64, 9, FREE), (97, 9, FREE), (119, 9, FREE)]
ARMS = [38, 38, 123, 123, 123, 101, 101]


def extract(elf, section):
    tab = elf.get_section_by_name('.rela'+section.name)
    symbols = elf.get_section(tab['sh_link'])
    rows = []
    for r in tab.iter_relocations():
        dst = symbols.get_symbol(r['r_info_sym'])
        require(dst['st_value'] == 0, 'interior symbol')
        rows.append(dict(offset=r['r_offset'], width=4, kind=r['r_info_type'],
                         addend=r['r_addend'], symbol=dst.name or elf.get_section(dst['st_shndx']).name))
    return rows


def build():
    with tempfile.TemporaryDirectory(dir='work') as tmp:
        out = Path(tmp).resolve()
        pair['prepare'](out, 0)
        (out/'src/main.rs').write_bytes((HERE/'seed.rs').read_bytes())
        env = dict(os.environ, CARGO_HOME=str(out/'home'), CARGO_TARGET_DIR=str(out/'target'),
                   CARGO_BUILD_JOBS='2', CARGO_INCREMENTAL='0', RUSTFLAGS=tier['FLAGS'])
        env.pop('CARGO_ENCODED_RUSTFLAGS', None)
        run = subprocess.run(tier['CMD'], cwd=out, env=env, text=True, capture_output=True)
        require(run.returncode == 0, run.stderr)
        found = []
        for path in (out/'target/release/deps').glob('risk_margin_table_serde-*.rcgu.o'):
            data = path.read_bytes()
            if not data.startswith(b'\x7fELF'):
                continue
            elf = ELFFile(io.BytesIO(data))
            for sym in elf.get_section_by_name('.symtab').iter_symbols():
                if sym['st_info']['type'] != 'STT_FUNC' or not sym['st_size']:
                    continue
                if all(x in sym.name for x in ('13drop_in_place', '6result6Result',
                         '16MarginTableSerde', '9rmp_serde6decode5Error')):
                    found.append((path, elf, sym))
        (obj, elf, sym), = found
        section = elf.get_section(sym['st_shndx'])
        body = section.data()
        require(len(body) == sym['st_size'] == SIZE and sym['st_value'] == 0, 'symbol')
        rules = seq['object_frames'](elf, obj, sym, SIZE)
        rows = extract(elf, section)
        table = elf.get_section_by_name('.rodata.'+sym.name)
        require(table.data() == bytes(28), 'table placeholder')
        entries = extract(elf, table)
        helper = elf.get_section_by_name(rows[1]['symbol'])
        require('13drop_in_place' in helper.name and '3std2io5error5Error' in helper.name, 'io drop')
        return sym.name, body, rows, entries, rules, len(helper.data())


def validate(node, table, body, name, rows, entries):
    require(len(node) == len(body) == SIZE, 'extent')
    require(len(rows) == len(FIELDS), 'count')
    require(rows[0]['symbol'] == '.rodata.'+name and '3std2io5error5Error' in rows[1]['symbol']
            and all(r['symbol'] == '_rjem_sdallocx' for r in rows[2:]), 'roles')
    for (pos, kind, dest), r in zip(FIELDS, rows):
        require((r['offset'], r['width'], r['kind'], r['addend']) == (pos, 4, kind, -4), 'RELA')
        require(body[pos:pos+4] == bytes(4), 'placed')
        require(VA+pos+4+struct.unpack_from('<i', node, pos)[0] == dest, 'destination')
    stats = compare(body, node, rows)
    require(stats['relocation_qualified'], 'unmasked')
    starts = {i.address for i in decode(node, 0)}
    require(len(entries) == 7 and len(table) == 28, 'table size')
    for i, (r, disp, arm) in enumerate(zip(entries, struct.unpack('<7i', table), ARMS)):
        require((r['offset'], r['kind'], r['symbol']) == (4*i, 2, '.text.'+name)
                and r['addend']-4*i == arm, 'PC32')
        require(TABLE+disp == VA+arm and arm in starts, 'dispatch')
    return stats


def landing_pads(lsda):
    require(lsda[:7] == bytes.fromhex('ff9bac0101a601'), 'LSDA header')
    f = io.BytesIO(lsda[7:7+166])

    def uleb():
        n = 0
        for shift in range(0, 35, 7):
            byte = f.read(1)[0]
            n |= (byte & 127) << shift
            if byte < 128:
                return n
        raise ValueError('ULEB128')

    rows = []
    while f.tell() < 166:
        start, length, pad, action = (uleb() for _ in range(4))
        rows.append((PARENT+start, length, PARENT+pad if pad else None, action))
    focus = [r for r in rows if 0x334b680 <= r[0] < 0x334b6ab or r[0] == 0x334b702]
    require(focus == [(0x334b680, 13, 0x334b729, 0), (0x334b68f, 13, 0x334b714, 0),
                      (0x334b69e, 13, 0x334b6ff, 0), (0x334b702, 55, 0x334b767, 1)], 'landing pads')
    return focus


def target():
    data = NODE.read_bytes()
    require(sha(data) == tier['SHA'], 'digest')
    elf = ELFFile(io.BytesIO(data))
    fdes = {r['start']: r for r in tier['eh_frame_records'](data)[1]}
    slots = {r['r_offset']: r for r in elf.get_section_by_name('.rela.dyn').iter_relocations()}

    def read(addr, n):
        offset, = elf.address_offsets(addr, n)
        return data[offset:offset+n]

    def relative(addr):
        r = slots[addr]
        require((r['r_info_type'], r['r_info_sym']) == (8, 0), 'relative')
        return r['r_addend']

    text = elf.get_section_by_name('.text')
    require(text['sh_addr'] <= VA and VA+SIZE <= text['sh_addr']+text['sh_size'], 'text')
    for addr, length in [(VA, SIZE), (IO, 209), (PARENT, 6813), (0x1881520, SIZE)]:
        require(fdes[addr]['end'] == addr+length, 'FDE')
        print(fdes[addr], 'file', hex(next(elf.address_offsets(addr, length))))
    require(fdes[VA]['lsda'] is None and fdes[PARENT]['lsda'] == 0x2ac914, 'LSDA')
    for addr, dest in [(FREE, 0x635de30), (0x64df520, 0x1681da0), (0x64df4c0, 0x1680cab)]:
        require(relative(addr) == dest, 'GOT')
        print('GOT', hex(addr), hex(dest))
    previous = Path('research/work-items/RE-002-node115-wave20-alloc-drop-link/linked-code.bin')
    require(read(IO, 209) == previous.read_bytes()[68839:69048], 'linked io drop')
    print('IO helper linked', sha(read(IO, 209)))
    parent = read(PARENT, 6813)
    ins = {i.address: i for i in decode(parent, PARENT)}
    sites = [i.address for i in ins.values() if i.mnemonic == 'call'
             and i.operands[0].type == capstone.CS_OP_IMM and i.operands[0].imm == VA]
    require(sites == [0x334b70a, 0x334b71f, 0x334b734], 'sites')
    for site in (0x334a737, 0x334b117):
        op = ins[site]
        require(op.mnemonic == 'lea' and site+op.size+op.disp == 0x64646e0, 'name xref')
    length, = struct.unpack('<Q', read(0x64646e8, 8))
    require(relative(0x64646e0) == 0x7956b3 and
            read(0x7956b3, length) == b'struct MarginTableSerde with 3 elements', 'descriptor')
    lsda = read(0x2ac914, 173)
    pads = landing_pads(lsda)
    print('parent LSDA header and call sites', lsda.hex())
    source = Path('src/node-runtime/vendor/rmp-serde-1.3.0/src/decode.rs').read_text().splitlines()
    for (start, _, pad, _), line, slot in zip(pads[:3], (621, 588, 569), (128, 128, 192)):
        loc = start+7+ins[start].disp
        n, row, col = struct.unpack('<QII', read(loc+8, 16))
        require((row, col) == (line, 17) and read(relative(loc), n).endswith(b'rmp-serde/src/decode.rs')
                and source[line-1][16:].startswith('depth_count!'), 'depth')
        require(ins[start+7].bytes[:2] == b'\xff\x15' and start+13+ins[start+7].disp == 0x64df520,
                'panic')
        require(read(pad, 7) == bytes.fromhex('4889c3488dbc24') and ins[pad+3].disp == slot
                and pad+11 in sites and ins[pad+16].mnemonic == 'jmp'
                and ins[pad+16].operands[0].imm == 0x334b855, 'cleanup')
        print('depth', line, hex(loc), hex(start), read(start, 13).hex(), 'pad', hex(pad),
              read(pad, 21).hex(), 'stack', slot)
    require(ins[0x334b767].bytes[:2] == b'\xff\x15' and 0x334b76d+ins[0x334b767].disp == 0x64df4c0
            and read(0x334b855, 4) == bytes.fromhex('4889dfe8')
            and ins[0x334b858].operands[0].imm == 0x63f0a50, 'resume')
    tier['reject']('landing pads', landing_pads, tier['flip'](lsda, lsda.index(bytes.fromhex('e93200'))))
    return read(VA, SIZE), read(TABLE, 28), read(0x1881520, SIZE), pads


def main():
    print('RE-007 #3916 risk node #115', tier['SHA'], capstone.__version__, elftools.__version__)
    print(subprocess.check_output(['rustc', '+1.95.0', '-vV'], text=True).strip())
    print(subprocess.check_output(['readelf', '--version'], text=True).splitlines()[0])
    print(tier['FLAGS'], *tier['CMD'])
    node, table, other, pads = target()
    first = build()
    require(first == build(), 'repeat')
    name, body, rows, entries, rules, size = first
    print('Two clean builds identical', name, 'same-build IO extent', size)
    print('node', node.hex(), 'object', body.hex(), 'dispatch', table.hex())
    stats = validate(node, table, body, name, rows, entries)
    frames = subprocess.check_output(['readelf', '-wF', NODE], text=True)
    require(seq['frames'](frames, VA, SIZE) == rules, 'CFI')
    print(stats, 'CFI rows', len(rules)-1)
    reject, flip = tier['reject'], tier['flip']
    for pos, _, dest in FIELDS:
        print('operand', pos, hex(dest))
        reject('destination', validate, flip(node, pos), table, body, name, rows, entries)
    for i, arm in enumerate(ARMS):
        print('arm', i, hex(VA+arm), 'addend', entries[i]['addend'])
        reject('dispatch', validate, node, flip(table, 4*i), body, name, rows, entries)
    for pos in (10, 19, 39, 87, 124):
        reject('unmasked', validate, flip(node, pos), table, body, name, rows, entries)
    reject('extent', validate, node[:-1], table, body, name, rows, entries)
    reject('count', validate, node, table, body, name, rows[1:], entries)
    reject('RELA', validate, node, table, body, name, [dict(rows[0], addend=0), *rows[1:]], entries)
    reject('PC32', validate, node, table, body, name, rows, [dict(entries[0], addend=0), *entries[1:]])
    mismatch = compare(body, other, rows)['non_relocation_difference_offsets']
    require(mismatch == [39, 40], 'other reader')
    print('21 corruptions and parent LSDA mutation rejected. 0x1881520 unmasked differences', mismatch)
    record = dict(target_sha256=tier['SHA'], start=VA, end=VA+SIZE, parent=PARENT, pads=pads,
                  target_body_sha256=sha(node), source_body_sha256=sha(body), symbol=name,
                  relocations=rows, dispatch=entries, comparison=stats, cfi=rules, io_object_size=size)
    for file, data in [('drop.bin', body), ('records.json', (json.dumps({hex(VA): record}, indent=2, sort_keys=True)+'\n').encode())]:
        if '--write' in sys.argv:
            (HERE/file).write_bytes(data)
        require((HERE/file).read_bytes() == data, file)
        print(file, sha(data))


if __name__ == '__main__':
    main()
