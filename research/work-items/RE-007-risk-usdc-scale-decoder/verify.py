"""RE-007 #3916: static UsdcNtlScaleSerde MessagePack decoder comparison."""
import io
import json
import os
from pathlib import Path
import runpy
import struct
import subprocess
import sys
import tempfile

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = Path.cwd()
WORK = ROOT/'research/work-items'
BASE = WORK/'RE-002-node115-elf-rmp-message-readers'
seq = runpy.run_path(str(WORK/'RE-007-risk-clearinghouse-seq-read/verify.py'))
tier, require, NODE, sha, decode, compare = (seq[k] for k in
    ('tier', 'require', 'NODE', 'sha', 'decode', 'compare'))
flip, reject = tier['flip'], tier['reject']
SIZE = 2378
# Marker table, visitor calls, descriptor references, cleanup and GOT slots.
DEST = {
    0x1932410: """4d85dc 64e2d18 4d8960 251d320 641ccb0 641ccb0 641ccb0 1828850
    251cd30 64dfca8 251b810 641ece0 641ce90 17fbb40 251ec60 64e2228 25e1e80
    251b810 189f500 641ece0 641ce90 17fbb40 641f9b0 64df848 641f9f8 64df848
    641f9c8 64df848 641f9c8 64df520 641f9e0 64df848 641f9b0 64df520 641f9f8
    64df520 189f500 189f500 189f500 63f0a50 64df4c0""",
    0x30546c0: """664188 64e2d18 66450c 45df150 64622f0 64622f0 64622f0 2fae740
    45b9890 64dfca8 45b4090 64642f0 64624d0 2f7fe90 45e2580 64e2228 421b1a0
    45b4090 30273d0 64642f0 64624d0 2f7fe90 6464f60 64df848 6464fa8 64df848
    6464f78 64df848 6464f78 64df520 6464f90 64df848 6464f60 64df520 6464fa8
    64df520 30273d0 30273d0 30273d0 63f0a50 64df4c0""",
}
GOT = {0x64e2d18: 0x33fbda0, 0x64e2228: 0x3423120, 0x64dfca8: 0x16815e0,
       0x64df848: 0x1681e40, 0x64df520: 0x1681da0, 0x64df4c0: 0x1680cab}
FLAGS = '-Csymbol-mangling-version=v0'
CMD = 'cargo +1.95.0 rustc --offline --locked --release -- -Csave-temps -Clinker=true'.split()


def extract(e, obj, sym):
    def relocations(section):
        rows = e.get_section_by_name('.rela' + section.name)
        syms = e.get_section(rows['sh_link'])
        for r in rows.iter_relocations():
            dst = syms.get_symbol(r['r_info_sym'])
            require(dst['st_value'] == 0, 'symbol offset')
            name = dst.name or e.get_section(dst['st_shndx']).name
            yield dict(offset=r['r_offset'], kind=r['r_info_type'], width=4,
                       addend=r['r_addend'], symbol=name), dst['st_shndx']

    text = e.get_section(sym['st_shndx'])
    require(text.name == '.text.'+sym.name and sym['st_value'] == 0 and
            len(text.data()) == sym['st_size'] == SIZE, 'symbol')
    table = e.get_section_by_name('.rodata.'+sym.name)
    require(table.data() == bytes(972), 'table extent')
    entries = []
    for j, (row, section) in enumerate(relocations(table)):
        require(section == sym['st_shndx'] and row['kind'] == 2 and row['offset'] == j*4,
                'jump relocation')
        entries.append(row['addend'] - 4*(j if j < 225 else j-225))
    require(len(entries) == 243, 'table count')
    fields, locations, literals = [], {}, {}
    # Follow the compiler-emitted descriptor pointers, including the tuple
    # visitor expectation also used by the already registered byte readers.
    def pointer(index, at):
        desc = e.get_section(index)
        r, = e.get_section_by_name('.rela'+desc.name).iter_relocations()
        require((r['r_offset'], r['r_info_type'], r['r_addend']) == (at, 1, 0), 'pointer')
        return e.get_section_by_name('.symtab').get_symbol(r['r_info_sym'])

    for row, section in relocations(text):
        fields.append(row)
        if row['offset'] in (0x307, 0x5ec):
            dst = pointer(section, 0)
            literal = e.get_section(dst['st_shndx']).data()
            desc = e.get_section(section).data()
            require(dst['st_value'] == 0 and desc[8:16] == struct.pack('<Q', len(literal)), 'length')
            literals[row['offset']] = literal
        if row['offset'] == 0x5f3:
            vtable = e.get_section(section).data()
            require(b'Expected' in pointer(section, 24).name.encode(), 'fmt')
        if row['offset'] == 0x449:
            helper = e.get_section(section)
            visitor = helper.data(), [r for r, _ in relocations(helper)]
            require('9visit_seq' in helper.name and '17UsdcNtlScaleSerde' in helper.name,
                    'visit_seq specialization')
        if 0x8a3 <= row['offset'] <= 0x8f5 and row['kind'] == 2:
            locations[row['offset']] = e.get_section(section).data()[16:]
    lsda = e.get_section_by_name('.gcc_except_table.'+sym.name).data()
    return (sym.name, text.data(), fields, entries, locations, lsda,
            seq['object_frames'](e, obj, sym, SIZE), literals, vtable, visitor)


def build(baseline=False):
    with tempfile.TemporaryDirectory(dir='work') as tmp:
        out = Path(tmp).resolve()
        for file in ('Cargo.toml', 'types/Cargo.toml', 'Cargo.lock'):
            src = (BASE/file).read_text()
            dest = out/file
            dest.parent.mkdir(exist_ok=True)
            dest.write_text(src.replace('"../../../src', '"'+str(ROOT/'src')).replace(
                '"../../RE-002', '"'+str(WORK/'RE-002')))
        for file in ('src/main.rs', 'types/src/lib.rs'):
            dest = out/file
            dest.parent.mkdir()
            dest.write_bytes((HERE/dest.name).read_bytes())
        if baseline:
            lib = out/'types/src/lib.rs'
            lib.write_text(lib.read_text().replace('#[inline(never)]', ''))
        env = dict(os.environ, CARGO_HOME=str(out/'home'), CARGO_TARGET_DIR=str(out/'target'),
                   CARGO_INCREMENTAL='0', CARGO_BUILD_JOBS='2', RUSTFLAGS=FLAGS)
        env.pop('CARGO_ENCODED_RUSTFLAGS', None)
        p = subprocess.run(CMD, cwd=out, env=env, text=True, capture_output=True)
        require(p.returncode == 0, p.stderr)
        found, sizes = [], []
        for obj in (out/'target/release/deps').glob('rmp_message_readers-*.rcgu.o'):
            data = obj.read_bytes()
            if not data.startswith(b'\x7fELF'):
                continue
            e = ELFFile(io.BytesIO(data))
            for s in e.get_section_by_name('.symtab').iter_symbols():
                if s['st_info']['type'] != 'STT_FUNC' or not s['st_size']:
                    continue
                if all(x in s.name for x in ('9rmp_serde6decode', '13ReadRefReaderSh',
                                              '9any_inner', '17UsdcNtlScaleSerde')):
                    print('candidate', s['st_size'], s.name)
                    sizes.append(s['st_size'])
                    if baseline and s['st_size'] == 2376:
                        code = e.get_section(s['st_shndx']).data()
                        calls = [i.address for i in decode(code, 0) if i.mnemonic == 'call']
                        require(all(i in calls and code[i] == 0xe8 for i in [0xa4, 0x66c]), 'direct calls')
                        print('baseline direct calls at +0xa4, +0x66c', sha(code))
                    if s['st_size'] == SIZE:
                        found.append(extract(e, obj, s))
        if baseline:
            require(2376 in sizes and SIZE not in sizes, 'baseline')
            return
        result, = found
        return result


def inspect(va, node, body, rels, dest):
    require(len(node) == len(body) == SIZE, 'extent')
    require(len(rels) == len(dest) == 41, 'count')
    for r, target in zip(rels, dest):
        i = r['offset']
        require(r['addend'] == (896 if i == 200 else -4) and body[i:i+4] == bytes(4), 'RELA')
        if r['kind'] == 4:
            require(body[i-1] == 0xe8, 'direct')
        elif r['kind'] == 9:
            require(body[i-2:i] == b'\xff\x15' and target in GOT, 'GOT')
        else:
            require(r['kind'] == 2 and body[i-2] == 0x8d, 'data')
        require(va+i+4+struct.unpack_from('<i', node, i)[0] == target, 'destination')
    for idx, hint in [(1, '17UsdcNtlScaleSerde'), (15, 'PrimitiveVisitor'), (16, '5Token')]:
        require(hint in rels[idx]['symbol'], 'callee')
    require(all('7any_num' in rels[j]['symbol'] for j in (1, 15)), 'numeric helpers')
    result = compare(body, node, rels)
    require(result['relocation_qualified'], 'unmasked')
    return result


def switches(data, addr, va, entries):
    require(len(data) == len(entries)*4, 'table size')
    offsets = [addr+x-va for x, in struct.iter_unpack('<i', data)]
    require(offsets == entries, 'table target')


def save(name, data):
    path = HERE/name
    if '--write' in sys.argv:
        path.write_bytes(data)
    require(path.read_bytes() == data, name)
    print(name, sha(data))


def main():
    data = NODE.read_bytes()
    require(sha(data) == tier['SHA'], 'digest')
    print('RE-007 #3916 node #115', sha(data), 'lock', sha((BASE/'Cargo.lock').read_bytes()))
    print(subprocess.check_output(['rustc', '+1.95.0', '-vV'], text=True).strip())
    print('RUSTFLAGS', FLAGS, *CMD)
    if '--baseline' in sys.argv:
        build(True)
    first = build()
    require(first == build(), 'repeat')
    name, body, rels, entries, locations, lsda, rules, literals, vtable, visitor = first
    print('Two builds agree', body.hex())
    save('decoder.bin', body)
    e = ELFFile(io.BytesIO(data))
    frames = {r['start']: r for r in tier['eh_frame_records'](data)[1]}
    slots = {r['r_offset']: r['r_addend'] for r in e.get_section_by_name('.rela.dyn').iter_relocations()
             if r['r_info_type'] == 8 and r['r_info_sym'] == 0}
    def read(addr, n):
        off, = e.address_offsets(addr, n)
        return data[off:off+n]
    for slot, addr in GOT.items():
        require(slots[slot] == addr, 'GOT referent')
        print('RELATIVE', hex(slot), hex(addr))
    text = subprocess.check_output(['readelf', '-wF', NODE], text=True)
    records = {}
    for va, targets in DEST.items():
        dest = [int(v, 16) for v in targets.split()]
        node = read(va, SIZE)
        fde = frames[va]
        require(fde['end'] == va+SIZE and seq['frames'](text, va, SIZE) == rules, 'CFI')
        require(len(lsda) == 52 and read(fde['lsda'], 52) == lsda, 'exception table')
        print(fde, 'file', hex(next(e.address_offsets(va, SIZE))), node.hex())
        print('LSDA', lsda.hex(), 'CFI rows', len(rules)-1)
        result = inspect(va, node, body, rels, dest)
        print(hex(va), result['raw_equal_bytes'], result['equal_non_relocation_bytes'])
        starts = {i.address for i in decode(node, 0)}
        require(set(entries) <= starts, 'not instruction')
        for addr, rows in [(dest[0], entries[:225]), (dest[2], entries[225:])]:
            table = read(addr, len(rows)*4)
            switches(table, addr, va, rows)
            print('switch', hex(addr), len(rows), len(set(rows)), sha(table))
            for pos in (0, len(table)-4):
                reject('table target', switches, flip(table, pos), addr, va, rows)
        for i, literal in [(4, b'failed to fill whole buffer'),
                           (11, b'tuple struct UsdcNtlScaleSerde with 2 elements')]:
            addr = dest[i]
            require(literals[rels[i]['offset']] == literal, 'compiled literal')
            require(read(addr+8, 8) == struct.pack('<Q', len(literal)) and
                    read(slots[addr], len(literal)) == literal, 'descriptor')
            print(hex(addr), hex(slots[addr]), literal)
        require(len(locations) == 7, 'locations')
        for r, addr in zip(rels, dest):
            if r['offset'] in locations:
                size, line, col = struct.unpack('<QII', read(addr+8, 16))
                require(read(slots[addr], size).endswith(b'/rmp-serde/src/decode.rs') and
                        struct.pack('<II', line, col) == locations[r['offset']], 'panic location')
                print(hex(addr), line, col)
        require(len(vtable) == 32 and read(dest[12], 24) == vtable[:24] and
                dest[12] not in slots and slots[dest[12]+24] in frames, 'Expected vtable')
        print('Expected vtable', hex(dest[12]), vtable[:24].hex(), hex(slots[dest[12]+24]))
        helper, fields = visitor
        base = dest[7]
        require(frames[base]['end'] == base+219 and len(helper) == 219, 'visitor extent')
        target = read(base, 219)
        require([r['offset'] for r in fields] == [26, 33, 46, 76, 83, 99, 124, 209, 215]
                and all(r['addend'] == -4 for r in fields), 'visitor fields')
        require([r['symbol'] for r in fields[:6]] == [r['symbol'] for r in rels[11:14]]*2
                and '5Token' in fields[6]['symbol'], 'shared references')
        ends = [base+i+4+struct.unpack_from('<i', target, i)[0] for i in
                (r['offset'] for r in fields)]
        require(ends[:6] == dest[11:14]*2 and ends[6] == (0x25e1e00 if va == 0x1932410
                else 0x421b1c0) and ends[-1] == 0x64df520, 'visitor references')
        counts = compare(helper, target, fields)
        require(counts['relocation_qualified'], 'visitor bytes')
        print('uncredited visit_seq', hex(base), helper.hex(), sha(target),
              counts['raw_equal_bytes'], counts['equal_non_relocation_bytes'], list(map(hex, ends)))
        token = dest[16]
        wrapper = read(token, 17)
        token_name = token+7+struct.unpack_from('<i', wrapper, 3)[0]
        newtype = token+17+struct.unpack_from('<i', wrapper, 13)[0]
        require(frames[token]['end'] == token+17 and wrapper[:3] == b'\x48\x8d\x15' and
                wrapper[7:13] == bytes.fromhex('b905000000e9') and read(token_name, 5) == b'Token'
                and newtype == (0x17d0760 if va == 0x1932410 else 0x2f48380), 'Token')
        print('Token', hex(token), wrapper.hex(), hex(token_name), hex(newtype))
        parent, site = (0x1beb080, 0x1bebbe5) if va == 0x1932410 else (0x3274e70, 0x3275540)
        edge, = (x for x in decode(read(parent, frames[parent]['end']-parent), parent)
                 if x.address == site)
        require(edge.bytes[0] == 0xe8 and edge.operands[0].imm == va, 'caller')
        print('caller', hex(parent), hex(site), edge.bytes.hex())
        for r in rels:
            reject('destination', inspect, va, flip(node, r['offset']), body, rels, dest)
        for pos in (0, 0xa4, 0x66d, SIZE-5):
            reject('unmasked', inspect, va, flip(node, pos), body, rels, dest)
        reject('extent', inspect, va, node[:-1], body, rels, dest)
        reject('count', inspect, va, node, body, rels[:-1], dest)
        reject('RELA', inspect, va, node, body, [dict(rels[0], addend=0), *rels[1:]], dest)
        print('Rejected 41 changed references, four switch entries, four literal bytes, '
              'truncation, omitted field and changed addend')
        records[hex(va)] = dict(target_sha256=sha(data), start=va, end=va+SIZE,
            target_body_sha256=sha(node), source_body_sha256=sha(body), symbol=name,
            relocations=rels, destinations=dest, comparison=result, cfi=rules,
            lsda=lsda.hex(), switch_offsets=entries)
    save('records.json', (json.dumps(records, indent=2, sort_keys=True)+'\n').encode())


if __name__ == '__main__':
    main()
