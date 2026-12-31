"""RE-011 #3918. Compile in isolation and bind complete post-ThinLTO sections."""
import argparse
import hashlib
import io
import json
from pathlib import Path
import re
import shutil
import struct
import subprocess
import tempfile

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
NODE = ROOT / 'artifacts/node/115/hl-node'
DIGEST = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'

WIRE = HERE.parent / 'RE-011-node115-evm-signed-wire-176a1f0'
CARGO = ['cargo', '+1.95.0', 'build', '--offline', '--locked', '--release']
# ELF VA, exclusive end, two independent call sites, number of RELA fields
UNITS = {
    'TxLegacy': (0x176ba60, 0x176badf, (0x176b358, 0x176ec19), 8),
    'TxEip1559': (0x176bae0, 0x176bbd1, (0x176b38b, 0x176ec49), 10),
    'TxEip2930': (0x176bbe0, 0x176bcd1, (0x176b33d, 0x176ec01), 10),
    'TxEip4844': (0x176bce0, 0x176bd51, (0x176b373, 0x176ec31), 9),
    'TxEip7702': (0x176bd60, 0x176bdd1, (0x176b3a3, 0x176ebe6), 9),
}
ROLES = {
    0x48150a: (2, '.rodata..Lanon.'),
    0x6410688: (2, '.data.rel.ro..Lanon.'),
    0x64df6b8: (9, 'panicking9panic_fmt'),
    0x64df4c0: (9, 'panicking16panic_in_cleanup'),
    0x64df4a0: (9, '_rjem_sdallocx'),
    0x63f0a50: (4, '_Unwind_Resume'),
    0x176c1a0: (4, 'drop_in_place$LT$evm_signed_wire..TxEip4844$GT$'),
    0x176c260: (4, 'drop_in_place$LT$evm_signed_wire..TxEip7702$GT$'),
}
SLOTS = {
    0x64df6b8: 0x1680e80, 0x64df4c0: 0x1680cab, 0x64df4a0: 0x635de30,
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


def build(package, target_dir):
    subprocess.run(CARGO + ['--target-dir', target_dir], cwd=package, check=True)
    archive = target_dir / 'release/libevm_signed_cleanup.a'
    members = subprocess.check_output(['ar', 't', archive], text=True).splitlines()
    result = {}
    for member in members:
        # Select the consumer crate, never the duplicate producer CGUs.
        if '.evm_signed_cleanup.' not in member:
            continue
        elf = ELFFile(io.BytesIO(subprocess.check_output(['ar', 'p', archive, member])))
        for sym in elf.get_section_by_name('.symtab').iter_symbols():
            if 'drop_in_place$LT$evm_signed_wire..Signed$LT$' not in sym.name:
                continue
            key, = [k for k in UNITS if '..' + k + '$GT$$GT$' in sym.name]
            section = elf.get_section(sym['st_shndx'])
            check(key not in result and sym['st_info']['type'] == 'STT_FUNC'
                  and sym['st_value'] == 0 and section.name == '.text.' + sym.name
                  and sym['st_size'] == section.data_size, 'STT_FUNC')
            rows = relocations(elf, section.name)
            result[key] = (sym.name, section.data(), rows)
            text, loc = dict.fromkeys(r['object_symbol'] for r in rows if r['kind'] == 2)
            pointer, = relocations(elf, loc)
            check(pointer['kind'] == 1 and pointer['offset'] == 0, 'Location RELA')
            location = elf.get_section_by_name(loc).data()
            size = int.from_bytes(location[8:16], 'little')
            start = pointer['addend']
            path = elf.get_section_by_name(pointer['object_symbol']).data()
            literals = (elf.get_section_by_name(text).data(), location,
                        path[start:start+size], pointer)
            check(result.setdefault('literals', literals) == literals, 'inconsistent literals')
    check(set(result) == set(UNITS) | {'literals'}, 'missing drop function')
    return result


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
        ]:
            rel = elf.get_section_by_name(section)
            info, = [info for s, info, a in struct.iter_unpack('<QQq', rel.data())
                     if s == slot and a == 0]
            sym = elf.get_section(rel['sh_link']).get_symbol(info >> 32)
            check(info & 0xffffffff == kind and sym.name == name, 'import ' + name)

        for start, _, calls, _ in UNITS.values():
            for va in calls:
                call = at(va, 5)
                check(call[0] == 0xe8 and va+5+i32(call, 1) == start, 'caller')
        for va in [0x176c1a0, 0x176c260]:
            check(sum(s == va for s, e in fdes) == 1, 'callee FDE')
        out['literals'] = (at(0x48150a, 60), at(0x6410688, 24), at(0x442e47, 86))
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

    text, location, path, pointer = candidate['literals']
    check((text, location, path) == tuple(node['literals']), 'panic message or Location')
    return dict(node_sha256=DIGEST, windows=result, destinations=bindings,
                callers={k: v[2] for k, v in UNITS.items()}, relative_slots=SLOTS,
                message=text.decode(), location_hex=location.hex(), pointer=pointer,
                filename=path.decode())


def reject(label, candidate, node):
    try:
        compare(candidate, node)
    except ValueError as err:
        print(label, 'rejected:', err)
    else:
        raise ValueError('accepted ' + label)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--rebuild', action='store_true', required=True)
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    print(HERE.name, DIGEST)
    print(subprocess.check_output(['rustc', '+1.95.0', '-Vv'], text=True).strip())
    print(subprocess.check_output(['readelf', '--version'], text=True).splitlines()[0])

    (ROOT / 'work').mkdir(exist_ok=True)
    print(' '.join(CARGO))
    node = target()
    with tempfile.TemporaryDirectory(dir=ROOT / 'work') as tmp:
        # A workspace-relative path keeps the exact symbol suffixes stable.
        package = Path(tmp) / 'cleanup'
        dep = package / WIRE.name
        for orig, dst in [(HERE, package), (WIRE, dep)]:
            dst.mkdir()
            for filename in ['lib.rs', 'Cargo.toml', 'Cargo.lock']:
                shutil.copyfile(orig / filename, dst / filename)
        for crate, old, new in [(dep, '[workspace]', ''),
                                (package, '../' + WIRE.name, WIRE.name)]:
            manifest = crate / 'Cargo.toml'
            manifest.write_text(manifest.read_text().replace(old, new))
        target_dir = Path(tmp) / 'build'
        candidate = build(package, target_dir)
        result = compare(candidate, node)
        result['controls'] = {k: result['windows'].pop(k) for k in UNITS if k != 'TxLegacy'}
        print(json.dumps(result, indent=2, sort_keys=True))
        source = dep / 'lib.rs'
        original = source.read_text()
        for label, old, new in [
            ('wide parity', 'pub y_parity: bool', 'pub y_parity: u128'),
            ('larger Legacy', 'chain_id: Option<u64>', 'chain_id: Option<u64>, extra: u128'),
        ]:
            check(original.count(old) == 1, 'variant anchor')
            source.write_text(original.replace(old, new))
            other = build(package, target_dir)
            print(label, {k: len(other[k][1]) for k in UNITS})
            check(other['TxLegacy'][1] != candidate['TxLegacy'][1], 'unchanged Legacy')
            reject(label, other, node)

    for label, key, pos in [('opcode', 'TxLegacy', 0), ('masked call', 'TxEip4844', 5),
                            ('message', 0, 0), ('column', 1, 20), ('path', 2, 8)]:
        bad = node.copy()
        bad['literals'] = list(node['literals'])
        container = bad if isinstance(key, str) else bad['literals']
        buf = bytearray(container[key])
        buf[pos] ^= 1
        container[key] = bytes(buf)
        reject(label, candidate, bad)

    # Swap the two distinct inner drops without breaking bijectivity.
    bad = node.copy()
    for key, wrong in [('TxEip4844', 0x176c260), ('TxEip7702', 0x176c1a0)]:
        buf = bytearray(node[key])
        struct.pack_into('<i', buf, 5, wrong - UNITS[key][0] - 9)
        bad[key] = bytes(buf)
    reject('swapped inner drops', candidate, bad)
    outputs = {key+'.bin': candidate[key][1] for key in result['windows']}
    outputs['records.json'] = (json.dumps(result, indent=2, sort_keys=True)+'\n').encode()
    for name, value in outputs.items():
        if args.write:
            (HERE / name).write_bytes(value)
        check((HERE / name).read_bytes() == value, 'stale ' + name)


if __name__ == '__main__':
    main()
