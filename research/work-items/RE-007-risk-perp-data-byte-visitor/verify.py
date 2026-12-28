"""RE-007 #3916. Static comparison of the PerpData byte sequence visitor."""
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
WORK = Path('research/work-items').resolve()
seq = runpy.run_path(str(WORK/'RE-007-risk-clearinghouse-seq-read/verify.py'))
tier, require, sha, compare, decode = (seq[k] for k in ('tier', 'require', 'sha', 'compare', 'decode'))
VA, SIZE = 0x184f600, 979
SIDE = [0x64dfed0, 0x2d49fb0, 0x44f07a, 0x18be120]
DESC = [0x641f1d0, 0x641ce90]
DEST = [*DESC, 0x17fbb40, 0x269cde0, 0x642caf8, *SIDE, 0x642cbb8, *SIDE,
        0x269e450, *DESC, 0x25d7460, 0x642e2b8, 0x64df520]
HELPERS = [(3, 0x6436850, b'Px'), (14, 0x6436710, b'Szi'), (17, 0x6432670, b'RawLeverage')]
CMD = 'cargo +1.95.0 rustc --offline --locked --release -- -Csave-temps -Clinker=true'.split()
FLAGS = '-Csymbol-mangling-version=v0'


def build(control=None):
    with tempfile.TemporaryDirectory(dir='work') as tmp:
        out = Path(tmp).resolve()
        base = WORK/'RE-002-node115-elf-rmp-message-readers'
        for name in ('Cargo.toml', 'types/Cargo.toml', 'Cargo.lock'):
            path = out/name
            path.parent.mkdir(exist_ok=True)
            path.write_text((base/name).read_text(encoding="utf-8").replace('"../../../src',
                '"'+str(Path('src').resolve())).replace('"../../RE-002', '"'+str(WORK/'RE-002')), encoding="utf-8")
        (out/'src').mkdir()
        (out/'types/src').mkdir()
        (out/'src/main.rs').write_text('fn main() { types::keep(); }', encoding="utf-8")
        src = (HERE/'lib.rs').read_text(encoding="utf-8")
        if control == 'required sides':
            src = src.replace('    #[serde(default)]\n', '', 2)
        if control == 'default visit_u8':
            start = src.index('            #[inline(always)]')
            src = src[:start] + src[src.index('            fn visit_newtype_struct'):]
        (out/'types/src/lib.rs').write_text(src, encoding="utf-8")
        env = dict(os.environ, CARGO_HOME=str(out/'home'), CARGO_TARGET_DIR=str(out/'target'),
                   CARGO_BUILD_JOBS='2', CARGO_INCREMENTAL='0', RUSTFLAGS=FLAGS)
        env.pop('CARGO_ENCODED_RUSTFLAGS', None)
        p = subprocess.run(CMD, cwd=out, env=env, text=True, capture_output=True)
        require(p.returncode == 0, p.stderr)
        definitions, found = {}, []
        for obj in (out/'target/release/deps').glob('rmp_message_readers-*.rcgu.o'):
            data = obj.read_bytes()
            if not data.startswith(b'\x7fELF'):
                continue
            elf = ELFFile(io.BytesIO(data))
            for s in elf.get_section_by_name('.symtab').iter_symbols():
                if not isinstance(s['st_shndx'], int) or not s.name:
                    continue
                definitions.setdefault(s.name, []).append((elf, s))
                if all(k in s.name for k in ('8PerpData', '9visit_seq', '6Copied', '5slice', '4Iterh')):
                    found.append((elf, s, obj))
        (elf, sym, obj), = found
        if control:
            print(control, 'extent', sym['st_size'])
            require(sym['st_size'] != SIZE, 'control')
            return
        require(sym['st_info']['type'] == 'STT_FUNC' and sym['st_size'] == SIZE and
                sym['st_value'] == 0, 'symbol')
        rules = seq['object_frames'](elf, obj, sym, SIZE)

        def extract(pair):
            e, s = pair
            section = e.get_section(s['st_shndx'])
            start = s['st_value']
            b = section.data()[start:start+s['st_size'] if s['st_size'] else None]
            rel = e.get_section_by_name('.rela'+section.name)
            rows, refs = [], []
            if rel is not None:
                for r in rel.iter_relocations():
                    dst = e.get_section(rel['sh_link']).get_symbol(r['r_info_sym'])
                    name = dst.name or e.get_section(dst['st_shndx']).name
                    rows.append(dict(offset=r['r_offset']-start, kind=r['r_info_type'],
                                     addend=r['r_addend'], width=8 if r['r_info_type'] == 1 else 4,
                                     symbol=name))
                    if dst['st_shndx'] == 'SHN_UNDEF':
                        ref, = definitions[name]
                    else:
                        ref = e, dst
                    refs.append(ref)
            return b, rows, refs

        body, rows, refs = extract((elf, sym))
        require(len(body) == SIZE and len(rows) == 20, 'body')
        require(all(x in rows[i]['symbol'] for i, x in [(2, 'invalid_length'), (5, 'Unexpected'),
                (6, 'Expected'), (8, '6custom'), (19, 'panic_const_add_overflow')]), 'role')
        require(rows[0]['symbol'] == rows[15]['symbol'] and
                rows[1]['symbol'] == rows[16]['symbol'] and
                [r['symbol'] for r in rows[5:9]] == [r['symbol'] for r in rows[10:14]], 'shared')
        helpers = []
        vts = [(refs[1], DESC[1], None), (refs[4], DEST[4], b'SideMap'), (refs[9], DEST[9], b'SideMap')]
        for index, vt, label in HELPERS:
            require(label.decode() in rows[index]['symbol'] and
                    'U8Deserializer' in rows[index]['symbol'], 'newtype')
            code, fields, targets = extract(refs[index])
            helpers.append((code, fields))
            vts.append((targets[0], vt, label))
            require([x['symbol'] for x in fields[1:]] == [x['symbol'] for x in rows[5:9]], 'format')
        tables = []
        for ref, addr, label in vts:
            table, pointers, methods = extract(ref)
            ptr, = pointers
            require((ptr['offset'], ptr['kind'], ptr['addend']) == (24, 1, 0), 'method')
            code, fields, strings = extract(methods[0])
            if label:
                require(extract(strings[0])[0] == b'tuple struct '+label, 'newtype name')
            tables.append((addr, label, table, code, fields))
        literals = []
        for i in (0, 18):
            desc, pointers, strings = extract(refs[i])
            ptr, = pointers
            require((ptr['offset'], ptr['kind']) == (0, 1), 'pointer')
            length, = struct.unpack_from('<Q', desc, 8)
            start = ptr['addend']
            literals.append((desc, extract(strings[0])[0][start:start+length]))
        fmt = extract(refs[7])[0]
        return sym.name, body, rows, rules, helpers, tables, literals, fmt, extract(refs[6])[0]


def inspect(va, code, node, fields, expected):
    require(len(node) == len(code), 'extent')
    require(len(fields) == len(expected), 'count')
    ends = {i.address+i.size: i for i in decode(code, 0)}
    for r, dest in zip(fields, expected):
        off = r['offset']
        i = ends[off+4]
        kind = 4 if i.bytes[0] == 0xe8 else 9 if i.mnemonic in ('mov', 'call') else 2
        require((r['kind'], r['addend'], code[off:off+4]) == (kind, -4, bytes(4)), 'field')
        require(va+off+4+struct.unpack_from('<i', node, off)[0] == dest, 'destination')
    result = compare(code, node, fields)
    require(result['relocation_qualified'], 'unmasked')
    return result


def main():
    raw = seq['NODE'].read_bytes()
    require(sha(raw) == tier['SHA'], 'digest')
    elf = ELFFile(io.BytesIO(raw))
    fdes = {r['start']: r for r in tier['eh_frame_records'](raw)[1]}
    slots = {r['r_offset']: r['r_addend'] for r in
             elf.get_section_by_name('.rela.dyn').iter_relocations()
             if r['r_info_type'] == 8 and r['r_info_sym'] == 0}

    def read(addr, size):
        pos, = elf.address_offsets(addr, size)
        return raw[pos:pos+size]

    def function(addr, size):
        require(fdes[addr]['end'] == addr+size, 'FDE')
        return read(addr, size)

    print('RE-007 risk #3916', hex(VA), tier['SHA'])
    print(subprocess.check_output(['rustc', '+1.95.0', '-vV'], text=True).strip())
    print(FLAGS, *CMD)
    caller = function(0x18e0910, 5514)
    edge, = (i for i in decode(caller, 0x18e0910) if i.address == 0x18e1bb5)
    require(edge.bytes[0] == 0xe8 and edge.operands[0].imm == VA, 'caller')
    node = function(VA, SIZE)
    require(fdes[VA]['lsda'] is None, 'LSDA')
    print('caller', hex(edge.address), edge.bytes.hex(), fdes[VA], node.hex())
    if '--baseline' in sys.argv:
        build('default visit_u8')
        build('required sides')
    built = build()
    require(built == build(), 'two clean builds')
    name, body, rows, rules, helpers, tables, literals, fmt, display = built
    result = inspect(VA, body, node, rows, DEST)
    text = subprocess.check_output(['readelf', '-wF', seq['NODE']], text=True)
    require(rules == seq['frames'](text, VA, SIZE), 'CFI')
    print(name, body.hex(), result, rules)
    for r, dest in zip(rows, DEST):
        print(r['offset'], r['kind'], hex(dest), r['symbol'])
    require(slots[0x64dfed0] == 0x5c4f380 and slots[0x64df520] == 0x1681da0 and
            all(a in fdes for a in (0x5c4f380, 0x1681da0, 0x17fbb40, 0x18be120)), 'calls')
    require(display == function(0x2d49fb0, 16), 'Display')
    for (index, table, label), (code, fields) in zip(HELPERS, helpers, strict=True):
        addr = DEST[index]
        counts = inspect(addr, code, function(addr, 114), fields, [table, *SIDE])
        print('existing reader', hex(addr), label, counts['raw_equal_bytes'],
              counts['equal_non_relocation_bytes'])
    for addr, label, header, code, fields in tables:
        require(header == read(addr, 32) and len(header) == 32, 'vtable header')
        method = slots[addr+24]
        target = function(method, len(code))
        if label:
            literal = b'tuple struct '+label
            ptr = method+18+struct.unpack_from('<i', target, 14)[0]
            require(read(ptr, len(literal)) == literal and len(code) == 25, 'literal')
            inspect(method, code, target, fields, [ptr])
        else:
            require(code == target and len(code) == 23 and not fields, 'Expected')
        print('vtable', hex(addr), hex(method), label, target.hex())
    (desc, expected), (location, path) = literals
    require(desc == read(DESC[0], 16) and expected == b'struct PerpData with 5 elements' and
            read(slots[DESC[0]], 31) == expected, 'description')
    suffix = b'/src/de/value.rs'
    require(path.endswith(suffix) and read(slots[DEST[18]], 64).endswith(suffix) and
            location[16:] == read(DEST[18]+16, 8) == struct.pack('<II', 1096, 17), 'Location')
    template = b'\x0einvalid type: \xc0\x0b, expected \xc0\x00'
    require(fmt == template and read(SIDE[2], len(template)) == template, 'template')
    print(expected, 'value.rs 1096:17', template.hex())
    flip, reject = tier['flip'], tier['reject']
    for r in rows:
        reject('destination', inspect, VA, body, flip(node, r['offset']), rows, DEST)
    for pos in (0, 0x2f, 0x340, 0x38b):
        reject('unmasked', inspect, VA, body, flip(node, pos), rows, DEST)
    reject('extent', inspect, VA, body, node[:-1], rows, DEST)
    reject('count', inspect, VA, body, node, rows[:-1], DEST)
    reject('field', inspect, VA, body, node, [dict(rows[0], addend=0), *rows[1:]], DEST)
    print('Rejected 20 destinations, four byte changes, truncation, missing field and bad addend')
    record = dict(target_sha256=sha(raw), start=VA, end=VA+SIZE, symbol=name, cfi=rules,
                  target_body_sha256=sha(node), source_body_sha256=sha(body),
                  relocations=rows, destinations=DEST, comparison=result)
    for file, data in [('visitor.bin', body), ('records.json', (json.dumps(
            {hex(VA): record}, indent=2)+'\n').encode())]:
        if '--write' in sys.argv:
            (HERE/file).write_bytes(data)
        require((HERE/file).read_bytes() == data, file)
        print(file, sha(data))


if __name__ == '__main__':
    main()
