"""Static Rust duration deque insertion and growth comparison. MIT."""
from pathlib import Path
from hashlib import sha256
import json
import struct
import subprocess
import sys
import tempfile

here = Path(__file__).resolve().parent
sys.path.insert(0, str(here.parent / 'duration-collector'))
from compare import TARGET, data, secs, slots, decode, lines, show, validate, verify_calls

assert __debug__
insert, grow, wrap, one = 0x4548aa0, 0x455d980, 0x457b890, 0x43bc3d0
tokens = {insert: '10insert_mut17', grow: '4grow17', wrap: '9wrap_copy17', one: '8grow_one17'}


def extract(obj, sym):
    image = obj.read_bytes()
    sections = {r[1]: (int(r[5], 16), int(r[2], 16))
                for l in lines('objdump', '-h', obj) if (r := l.split()) and r[0].isdigit()}
    symbols = {r[-1]: (r[3], int(r[0], 16), int(r[4], 16))
               for l in lines('objdump', '-t', obj)
               if len(r := l.split()) >= 6 and r[2] in ('O', 'F')}

    def read(s):
        section, off, size = symbols[s]
        pos, n = sections[section]
        assert size and off + size <= n
        return image[pos+off:pos+off+size]

    def refs(s):
        return [l.split() for l in lines('objdump', '-r', '-j', symbols[s][0], obj)
                if 'R_X86_64_' in l]

    section, off, n = symbols[sym]
    assert section.endswith('.' + sym) and off == 0 and n == sections[section][1]
    fields = []
    for p, kind, expr in refs(sym):
        name, addend = expr.rsplit('-', 1)
        assert int(addend, 16) == 4
        body = path = None
        if kind == 'R_X86_64_PC32':
            body = read(name)
            if symbols[name][0].startswith('.data.rel.ro'):
                (offset, typ, string), = refs(name)
                assert typ == 'R_X86_64_64' and int(offset, 16) == 0
                path = read(string)
        fields.append((int(p, 16), kind, name, body, path))
    return sym, read(sym), fields


def build():
    with tempfile.TemporaryDirectory(dir='work') as tmp:
        cmd = ['rustc', '--edition=2021', '--crate-type=lib', '-O', '-Ccodegen-units=16',
               '-Coverflow-checks=yes', '--emit=obj']
        print(*cmd, 'flat.rs')
        subprocess.run([*cmd, '--out-dir', tmp, here / 'flat.rs'], check=True)
        defs = [(o, l.split()[-1]) for o in sorted(Path(tmp).glob('*.o'))
                for l in lines('nm', '-S', o) if ' T ' in l]
        result = {}
        for addr, token in tokens.items():
            (obj, sym), = [(o, s) for o, s in defs if token in s]
            result[addr] = extract(obj, sym)
        return result


def at(v, n):
    s, = [s for s in secs if s['name'] in ('.rodata', '.data.rel.ro')
          and s['address'] <= v <= s['address'] + s['size'] - n]
    pos = v - s['address'] + s['offset']
    return data[pos:pos+n]


def compare(addr, built, bindings):
    sym, raw, refs = built[addr]
    ins = decode(addr)
    show(ins)
    target = b''.join(i.bytes for i in ins)
    print(sym, len(raw), sha256(raw).hexdigest(), raw.hex())
    assert len(raw) == len(target) and len(refs) == len(bindings)
    placed = bytearray(raw)
    for (p, kind, name, body, path), (token, dest) in zip(refs, bindings):
        print(hex(p), kind, name, '-4', hex(dest))
        assert token in name and placed[p:p+4] == bytes(4)
        if path is not None:
            assert body[:8] == bytes(8) and len(body) == 24
            n, line, col = struct.unpack('<QII', body[8:])
            print('location', body.hex(), hex(slots[dest]), path, n, line, col)
            assert body[8:] == at(dest+8, 16) and path == at(slots[dest], n) + b'\0'
        elif body is not None:
            print('message', body, at(dest, len(body)))
            assert body == at(dest, len(body))
        elif dest >= 0x64df000:
            assert kind == 'R_X86_64_GOTPCREL'
            if slots.get(dest) in built:
                assert built[slots[dest]][0] == name
        else:
            assert kind == 'R_X86_64_PLT32' and raw[p-1] == 0xe8
            if dest in built:
                assert built[dest][0] == name
        struct.pack_into('<i', placed, p, dest - 4 - addr - p)
    print('placed', placed.hex())
    assert placed == target and placed[:-1] != target
    for j in range(len(raw)):
        bad = placed.copy()
        bad[j] ^= 1
        assert bad != target
    for p, *_ in refs:
        bad = placed.copy()
        bad[p] ^= 8
        assert bad != target
    print(json.dumps(dict(start=hex(addr), bytes=len(raw), builds=2, relocations=len(refs),
                          raw_diff=sum(a != b for a, b in zip(raw, target)), placed_diff=0,
                          wrong_fields=len(refs), flips=len(raw), truncations=1)))


if __name__ == '__main__':
    for tool in ('rustc', 'objdump', 'nm', 'readelf'):
        print(lines(tool, '--version')[0])
    for src in (here / 'flat.rs', here.parent / 'duration-collector/collector.rs'):
        print(src.name, sha256(src.read_bytes()).hexdigest())
    caller = decode(0x3f15c10)
    validate(caller, insert, [0xa9])
    show([i for i in caller if i.address <= 0x3f15cc8])
    verify_calls({0x64eaca8: grow, 0x64e68f8: one, 0x64df6b8: 0x1680e80, 0x64df498: 0x141e264})
    imports = {0x64df568: 'memmove', 0x64df508: 'memcpy'}
    for l in lines('readelf', '-Wr', TARGET):
        if l.startswith(('00000000064df508 ', '00000000064df568 ')):
            print(l)
            assert 'GLOB_DAT' in l and imports.pop(int(l.split()[0], 16)) + '@' in l
    assert not imports
    built = build()
    assert built == build()
    move = ('memmove', 0x64df568)
    copy = (tokens[wrap], wrap)
    compare(insert, built, [(tokens[grow], 0x64eaca8), copy, copy, ('anon.', 0x7d3dad),
                            ('anon.', 0x648f368), ('panic_fmt', 0x64df6b8)])
    compare(wrap, built, [move]*9)
    compare(grow, built, [(tokens[one], 0x64e68f8), move, ('memcpy', 0x64df508)])
    compare(one, built, [('finish_grow', 0x43bd550), ('handle_error', 0x64df498)])
