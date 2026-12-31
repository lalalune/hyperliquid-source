"""RE-011 #3918. Compile in isolation and bind complete post-ThinLTO sections."""
import argparse
import hashlib
import io
import json
from pathlib import Path
import re
import struct
import subprocess
import tempfile

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
NODE = ROOT / 'artifacts/node/115/hl-node'
DIGEST = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'

RUST = ['rustc', '+1.95.0', '--edition=2021', '--crate-type=staticlib', '-Clto=thin',
        '-Ccodegen-units=16', '-Copt-level=3', '-Coverflow-checks=yes', 'signed.rs']
UNITS = {'signed': (0x176a1f0, 0x176b3f1, 'signed', 28)}
INITIALIZERS = {
    0x176d128: 'hash_legacy', 0x176d203: 'hash_2930', 0x176d171: 'hash_1559',
    0x176d1ba: 'hash_4844', 0x176d0df: 'hash_7702',
}
ROLES = {
    0x4813ac: (2, '.rodata.signed'),
    0x48150a: (2, '.rodata..Lanon.'),
    0x6410688: (2, '.data.rel.ro..Lanon.'),
    0x64df6b8: (9, 'panicking9panic_fmt'),
    0x64df4c0: (9, 'panicking16panic_in_cleanup'),
    0x64df508: (9, 'memcpy'),
    0x63f0a50: (4, '_Unwind_Resume'),
    0x1769260: (4, 'in_place_collect18from_iter_in_place'),
    0x176bbe0: (4, 'TxEip2930$GT$'),
    0x176ba60: (4, 'TxLegacy$GT$'),
    0x176bce0: (4, 'TxEip4844$GT$'),
    0x176bae0: (4, 'TxEip1559$GT$'),
    0x176bd60: (4, 'TxEip7702$GT$'),
    0x176c000: (4, 'AccessList$GT$'),
    **{va: (4, 'OnceLock$LT$T$GT$10initialize') for va in INITIALIZERS},
}
SLOTS = {
    0x64df6b8: 0x1680e80, 0x64df4c0: 0x1680cab, 0x64e22c0: 0x176a1f0,
    0x6410688: 0x442e47,
}


def check(condition, message):
    if not condition:
        raise ValueError(message)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def i32(data, off):
    return struct.unpack_from('<i', data, off)[0]


def relocations(elf, section):
    rel = elf.get_section_by_name('.rela' + section)
    check(rel['sh_info'] == elf.get_section_index(section), 'RELA section')
    symbols = elf.get_section(rel['sh_link'])
    rows = []
    for r in rel.iter_relocations():
        sym = symbols.get_symbol(r['r_info_sym'])
        name = sym.name
        if sym['st_info']['type'] == 'STT_SECTION':
            name = elf.get_section(sym['st_shndx']).name
        rows.append(dict(offset=r['r_offset'], width=8 if r['r_info_type'] == 1 else 4,
                         kind=r['r_info_type'], object_symbol=name, addend=r['r_addend']))
    return rows



def hash_roles(objects, rows):
    # Follow the object OnceLock initializer through its trait object to
    # the hash boundary so swapping two distinct initializers also fails.
    result = {}
    for row in rows:
        name = row['object_symbol']
        if 'OnceLock' not in name:
            continue
        section = '.text.unlikely.' + name
        elf, = [e for e in objects if e.get_section_by_name(section)]
        vtable = relocations(elf, section)[0]['object_symbol']
        entries = relocations(elf, '.data.rel.ro.' + vtable)
        check([r['offset'] for r in entries] == [24, 32], 'Once vtable')
        for entry in entries:
            calls = relocations(elf, '.text.' + entry['object_symbol'])
            role, = [r['object_symbol'] for r in calls if r['object_symbol'].startswith('hash_')]
            check(result.setdefault(name, role) == role, 'Once slots disagree')
    return result


def build(source):
    with tempfile.TemporaryDirectory(dir=ROOT / 'work') as tmp:
        (Path(tmp) / 'signed.rs').write_text(source)
        subprocess.run(RUST, cwd=tmp, check=True)
        archive = Path(tmp) / 'libsigned.a'
        members = subprocess.check_output(['ar', 't', archive], text=True).splitlines()
        objects = [ELFFile(io.BytesIO(subprocess.check_output(['ar', 'p', archive, member])))
                   for member in members if member.startswith('signed.signed.')]
        elf, = [e for e in objects if e.get_section_by_name('.text.signed')]
        sym, = elf.get_section_by_name('.symtab').get_symbol_by_name('signed')

        def data(name):
            return elf.get_section_by_name(name).data()

        body = data('.text.signed')
        check(sym['st_info']['type'] == 'STT_FUNC' and sym['st_value'] == 0
              and sym['st_size'] == len(body)
              and sym['st_shndx'] == elf.get_section_index('.text.signed'), 'STT_FUNC')
        rows = relocations(elf, '.text.signed')
        table, text, loc = [r['object_symbol'] for r in rows if r['kind'] == 2]
        check(table == '.rodata.signed', 'dispatch symbol')
        pointer, = relocations(elf, loc)
        check(pointer['kind'] == 1 and pointer['offset'] == 0, 'Location RELA')
        location = data(loc)
        size = int.from_bytes(location[8:16], 'little')
        start = pointer['addend']
        filename = data(pointer['object_symbol'])[start:start+size]
        return {'signed': ('signed', body, rows), 'hash_roles': hash_roles(objects, rows),
                'literals': (data(table), relocations(elf, table), data(text), location,
                             pointer, filename)}


def target():
    data = NODE.read_bytes()
    check(sha(data) == DIGEST, 'wrong node digest')
    frames = subprocess.check_output(['readelf', '-wf', NODE])
    fdes = [(int(s, 16), int(e, 16)) for s, e in
            re.findall(rb'FDE .*?pc=([\da-f]+)\.\.([\da-f]+)', frames)]
    with NODE.open('rb') as f:
        elf = ELFFile(f)

        def at(va, length):
            off, = elf.address_offsets(va, length)
            return data[off:off+length]

        out = {}
        for key, (a, b, _, _) in UNITS.items():
            check([(s, e) for s, e in fdes if s < b and a < e] == [(a, b)], 'FDE ' + key)
            out[key] = at(a, b-a)
        dyn = elf.get_section_by_name('.rela.dyn')
        bindings = [(slot, kind, addend) for slot, kind, addend in
                    struct.iter_unpack('<QQq', dyn.data()) if slot in SLOTS]
        check(sorted(bindings) == sorted((s, 8, d) for s, d in SLOTS.items()), 'RELATIVE')
        plt = at(0x63f0a50, 6)
        check(plt[:2] == b'\xff\x25', 'resume PLT')
        for section, slot, kind, name in [
            ('.rela.plt', 0x63f0a56+i32(plt, 2), 7, '_Unwind_Resume'),
            ('.rela.dyn', 0x64df508, 6, 'memcpy'),
        ]:
            rel = elf.get_section_by_name(section)
            info, = [info for s, info, a in struct.iter_unpack('<QQq', rel.data())
                     if s == slot and a == 0]
            sym = elf.get_section(rel['sh_link']).get_symbol(info >> 32)
            check(info & 0xffffffff == kind and sym.name == name, 'import ' + name)

        call = at(0x1769086, 6)
        check(call[:2] == b'\xff\x15' and 0x176908c+i32(call, 2) == 0x64e22c0, 'caller')
        for va, (kind, _) in ROLES.items():
            if kind == 4 and va != 0x63f0a50:
                check(sum(s == va for s, e in fdes) == 1, 'callee FDE')
        # In both node vtable entries the signature address is relative to
        # the borrowed signed payload. Each variant has a distinct offset.
        offsets = dict(hash_legacy=144, hash_2930=160, hash_1559=176,
                       hash_4844=208, hash_7702=192)
        relative = {s: d for s, k, d in struct.iter_unpack('<QQq', dyn.data()) if k == 8}
        out['callbacks'] = {}
        for va, role in INITIALIZERS.items():
            lea = at(va+0x2d, 7)
            check(lea[:3] == b'\x48\x8d\x0d', 'initializer vtable')
            table = va+0x34+i32(lea, 3)
            callbacks = [relative[table+i] for i in (24, 32)]
            for callback in callbacks:
                check(at(callback+0x1b, 7) == b'\x48\x8d\x96'+struct.pack('<I', offsets[role]),
                      'signature displacement')
            out['callbacks'][role] = dict(vtable=table, entries=callbacks, signature=offsets[role])
        out['literals'] = (at(0x4813ac, 20), at(0x48150a, 60), at(0x6410688, 24),
                           at(0x442e47, 86))
        return out


def compare(candidate, node):
    bindings, result = {}, {}
    for key, (start, end, _, count) in UNITS.items():
        name, body, rows = candidate[key]
        target_body = node[key]
        check(len(body) == len(target_body) == end-start and len(rows) == count, key+' extent/count')
        mask = set()
        for row in rows:
            off, symbol = row['offset'], row['object_symbol']
            check(row['width'] == 4 and 0 <= off <= len(body)-4 and row['addend'] == -4 and
                  body[off:off+4] == bytes(4), 'RELA operand')
            dest = start+off+4+i32(target_body, off)
            check(dest in ROLES, 'unknown destination')
            kind, role = ROLES[dest]
            check(kind == row['kind'] and role in symbol, 'callee or data role')
            check(bindings.setdefault(symbol, dest) == dest, 'symbol split')
            mask.update(range(off, off+4))
        check(len(mask) == 4*len(rows), 'overlapping RELA fields')
        diffs = [i for i, (a, b) in enumerate(zip(body, target_body)) if a != b]
        check(not set(diffs)-mask, 'non-relocation difference')
        result[key] = dict(start=start, end=end, symbol=name, source_sha256=sha(body),
                           target_sha256=sha(target_body), raw_equal=len(body)-len(diffs),
                           raw_diff_offsets=diffs, non_relocation_equal=len(body)-len(mask),
                           non_relocation_diffs=0, relocations=rows)
    check(len(bindings) == len(ROLES) and set(bindings.values()) == set(ROLES), 'bijection')

    check({bindings[sym]: role for sym, role in candidate['hash_roles'].items()}
          == INITIALIZERS, 'hash variant')
    raw, jumps, message, loc, pointer, path = candidate['literals']
    table, text, location, filename = node['literals']
    check(raw == bytes(20) and len(jumps) == 5, 'dispatch extent')
    arms = []
    for i, r in enumerate(jumps):
        offset = r['addend']-4*i
        check(r['offset'] == 4*i and r['kind'] == 2 and
              r['object_symbol'] == '.text.' + candidate['signed'][0] and
              0 <= offset < len(node['signed']) and
              0x176a1f0+offset == 0x4813ac+i32(table, 4*i), 'dispatch entry')
        arms.append(offset)
    check(message == text and loc == location and path == filename, 'panic literal or Location')
    return dict(node_sha256=DIGEST, windows=result, hash_roles=candidate['hash_roles'],
                callbacks=node['callbacks'], destinations=bindings, relative_slots=SLOTS,
                table_hex=table.hex(), jumps=jumps, arm_offsets=arms, message=text.decode(),
                location_hex=loc.hex(), pointer=pointer, filename=filename.decode())


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--rebuild', action='store_true', required=True)
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    print(HERE.name, DIGEST)
    print(subprocess.check_output(['rustc', '+1.95.0', '-Vv'], text=True).strip())
    print(subprocess.check_output(['readelf', '--version'], text=True).splitlines()[0])

    (ROOT / 'work').mkdir(exist_ok=True)
    print(' '.join(RUST))
    node = target()
    source = (HERE / 'lib.rs').read_text()
    candidate = build(source)
    check(candidate == build(source), 'second build differs')
    result = compare(candidate, node)
    print(json.dumps(result, indent=2, sort_keys=True))
    for label, old, new in [
        ('force inlining', '#[inline]\n    fn from(tx: TxEip7702)',
         '#[inline(always)]\n    fn from(tx: TxEip7702)'),
        ('truncate nonce', '            nonce,\n            gas_limit,',
         '            nonce: nonce as u32 as u64,\n            gas_limit,'),
    ]:
        left, sep, right = source.rpartition(old)
        check(sep, 'variant anchor')
        other = build(left + new + right)
        try:
            compare(other, node)
        except ValueError as err:
            print(label, len(other['signed'][1]), 'rejected:', err)
        else:
            raise ValueError('accepted ' + label)
    for label, key, pos in [('opcode', 'signed', 0), ('masked call', 'signed', 0x3c8),
                            ('jump table', 0, 4), ('message', 1, 0), ('column', 2, 20),
                            ('path', 3, 8)]:
        bad = node.copy()
        bad['literals'] = list(node['literals'])
        container = bad if isinstance(key, str) else bad['literals']
        buf = bytearray(container[key])
        buf[pos] ^= 1
        container[key] = bytes(buf)
        try:
            compare(candidate, bad)
        except ValueError as err:
            print(label, 'rejected:', err)
        else:
            raise ValueError('accepted ' + label)
    # Simulate the wrong semantic association without altering either body.
    swapped = candidate['hash_roles'].copy()
    a, b, *_ = swapped
    swapped[a], swapped[b] = swapped[b], swapped[a]
    try:
        compare(dict(candidate, hash_roles=swapped), node)
    except ValueError as err:
        print('swapped initializers rejected:', err)
    else:
        raise ValueError('accepted wrong hash variants')
    outputs = {key+'.bin': candidate[key][1] for key in UNITS}
    outputs['records.json'] = (json.dumps(result, indent=2, sort_keys=True)+'\n').encode()
    for name, value in outputs.items():
        if args.write:
            (HERE / name).write_bytes(value)
        check((HERE / name).read_bytes() == value, 'stale ' + name)


if __name__ == '__main__':
    main()
