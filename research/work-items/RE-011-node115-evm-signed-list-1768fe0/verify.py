"""RE-011 #3918. Compile in isolation and bind complete post-ThinLTO sections."""
import argparse
import hashlib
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
WIRE = HERE.parent / 'RE-011-node115-evm-tx-wire-176b400'
NODE = ROOT / 'artifacts/node/115/hl-node'
DIGEST = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
CARGO = ['cargo', '+1.95.0', 'rustc', '--release', '--offline', '--locked',
         '--bin', 'evm_signed_list', '--', '-Csave-temps']
UNITS = {
    'envelope': (0x1768680, 0x1768aa0, 'drop_in_place$LT$evm_signed_list..Envelope$GT$', 35),
    'guard': (0x1768aa0, 0x1768b5e, 'InPlaceDstDataSrcBufDrop', 6),
    'collect': (0x1768fe0, 0x1769253, 'from_iter_in_place', 15),
}
# Expected landing -> x86-64 relocation type and symbol role. No field offsets
# are supplied to the compiler or chosen by comparing the two byte streams.
ROLES = {
    0x481350: (2, '.rodata._ZN4core3ptr'),
    0x481370: (2, '.rodata..Lanon.'),
    0x6410468: (2, '.data.rel.ro..Lanon.'),
    0x64df6b8: (9, 'panicking9panic_fmt'),
    0x64df4c0: (9, 'panicking16panic_in_cleanup'),
    0x64df4a0: (9, '_rjem_sdallocx'),
    0x64df588: (9, '_rjem_realloc'),
    0x64df490: (9, 'alloc18handle_alloc_error'),
    0x64df508: (9, 'memcpy'),
    0x64e22c0: (9, 'SignedWire$u20$as$u20$core..convert..From$LT$evm_signed_list..Envelope'),
    0x63f0a50: (4, '_Unwind_Resume'),
    0x1768680: (4, UNITS['envelope'][2]),
    0x1768aa0: (4, UNITS['guard'][2]),
    0x1768b60: (4, 'IntoIter$LT$T$C$A$GT$$u20$as$u20$core..ops..drop..Drop'),
    0x1768cd0: (4, 'drop_in_place$LT$evm_signed_list..SignedWire$GT$'),
    0x1768f50: (4, 'InPlaceDrop$LT$evm_signed_list..SignedWire'),
}
SLOTS = {
    0x64df4a0: 0x635de30, 0x64df588: 0x635a7a0, 0x64df490: 0x141e251,
    0x64df6b8: 0x1680e80, 0x64df4c0: 0x1680cab, 0x64e22c0: 0x176a1f0,
    0x6410468: 0x442e47,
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


def extract(deps):
    found = {}
    for path in deps.glob('evm_signed_list-*.evm_signed_list-*.rcgu.o.rcgu.o'):
        with path.open('rb') as f:
            elf = ELFFile(f)
            for section in elf.iter_sections():
                if not section.name.startswith('.text.'):
                    continue
                for key, (start, end, needle, _) in UNITS.items():
                    if needle not in section.name or section.data_size != end-start:
                        continue
                    name = section.name[len('.text.'):]
                    sym, = elf.get_section_by_name('.symtab').get_symbol_by_name(name)
                    check(key not in found and sym['st_info']['type'] == 'STT_FUNC'
                          and sym['st_value'] == 0 and sym['st_size'] == section.data_size
                          and sym['st_shndx'] == elf.get_section_index(section.name), 'STT_FUNC')
                    rows = relocations(elf, section.name)
                    found[key] = (name, section.data(), rows)
                    if key == 'envelope':
                        table, text, loc = dict.fromkeys(
                            r['object_symbol'] for r in rows if r['kind'] == 2)
                        check(table == '.rodata.' + name, 'wrong dispatch table')
                        pointer, = relocations(elf, loc)
                        check(pointer['kind'] == 1 and pointer['offset'] == 0, 'Location RELA')
                        def data(s):
                            return elf.get_section_by_name(s).data()
                        location = data(loc)
                        size = int.from_bytes(location[8:16], 'little')
                        start_path = pointer['addend']
                        filename = data(pointer['object_symbol'])[start_path:start_path+size]
                        found['literals'] = (data(table), relocations(elf, table), data(text),
                                             location, pointer, filename)
    return found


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
        for site, dest in [(0x176b952, 0x1768fe0), (0x176a5b7, 0x1769260),
                           (0x1768ba0, 0x1768680), (0x1768f90, 0x1768cd0)]:
            call = at(site, 5)
            check(call[0] == 0xe8 and site+5+i32(call, 1) == dest, 'caller')
        out['literals'] = (at(0x481350, 16), at(0x481370, 60), at(0x6410468, 24),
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
            check(0 <= off <= len(body)-4 and row['addend'] == -4 and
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
    for key in ['envelope', 'guard']:
        check(bindings[candidate[key][0]] == UNITS[key][0], 'internal call')
    raw, jumps, message, loc, pointer, path = candidate['literals']
    table, text, location, filename = node['literals']
    check(raw == bytes(16) and len(jumps) == 4, 'dispatch extent')
    arms = []
    for i, r in enumerate(jumps):
        offset = r['addend']-4*i
        check(r['offset'] == 4*i and r['kind'] == 2 and
              r['object_symbol'] == '.text.' + candidate['envelope'][0] and
              0 <= offset < len(node['envelope']) and
              0x1768680+offset == 0x481350+i32(table, 4*i), 'dispatch entry')
        arms.append(offset)
    check(message == text and loc == location and path == filename, 'panic literal or Location')
    return dict(node_sha256=DIGEST, windows=result, destinations=bindings, relative_slots=SLOTS,
                table_hex=table.hex(), jumps=jumps, arm_offsets=arms, message=text.decode(),
                location_hex=loc.hex(), pointer=pointer, filename=filename.decode())


def builds():
    (ROOT / 'work').mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir=ROOT / 'work') as tmp:
        base = Path(tmp)
        # Cargo gives path dependencies outside the workspace an absolute
        # identity. Stage the identical Rust files under one workspace so the
        # mangled symbols stay reproducible in different checkout directories.
        crate = base / HERE.name
        crate.mkdir()
        (crate / WIRE.name).mkdir()
        for name in ['Cargo.lock', 'main.rs']:
            shutil.copyfile(HERE / name, crate / name)
        shutil.copyfile(WIRE / 'lib.rs', crate / WIRE.name / 'lib.rs')
        (crate / WIRE.name / 'Cargo.toml').write_text(
            (WIRE / 'Cargo.toml').read_text().replace('[workspace]', ''))
        (crate / 'Cargo.toml').write_text(
            (HERE / 'Cargo.toml').read_text().replace('../' + WIRE.name, WIRE.name))
        source = (HERE / 'lib.rs').read_text()

        def build(content):
            (crate / 'lib.rs').write_text(content)
            cmd = CARGO[:3] + ['--target-dir', str(base / 'target')] + CARGO[3:]
            subprocess.run(cmd, check=True, cwd=crate)
            deps = base / 'target/release/deps'
            found = extract(deps)
            # Leave the dependency cache intact, never reuse saved harness objects.
            for path in deps.glob('evm_signed_list-*.evm_signed_list-*.rcgu.o.rcgu.o'):
                path.unlink()
            return found

        candidate = build(source)
        check(candidate == build(source), 'second build differs')
        print('two builds agree')
        for label, old, new, key in [
            ('remove cache', 'pub hash: OnceLock<[u8; 32]>', 'pub hash: [u8; 32]', 'envelope'),
            ('reverse iteration', 't.into_iter().map', 't.into_iter().rev().map', 'collect'),
        ]:
            check(source.count(old) == 1, 'source anchor')
            variant = source.replace(old, new)
            if key == 'envelope':
                variant = variant.replace('use std::sync::OnceLock;', '')
            other = build(variant)
            check(key not in other or candidate[key][1] != other[key][1], label)
            print(label, 'rejected:', key, 'section absent at target size or bytes differ')
        return candidate


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--rebuild', action='store_true', required=True)
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    print(HERE.name, DIGEST)
    print(subprocess.check_output(['rustc', '+1.95.0', '-Vv'], text=True).strip())
    print(subprocess.check_output(['readelf', '--version'], text=True).splitlines()[0])
    print(' '.join(CARGO))
    node = target()
    candidate = builds()
    result = compare(candidate, node)
    print(json.dumps(result, indent=2, sort_keys=True))
    for label, key, pos in [('opcode', 'guard', 0), ('masked call', 'collect', 0xa8),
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
    outputs = {key+'.bin': candidate[key][1] for key in UNITS}
    outputs['records.json'] = (json.dumps(result, indent=2, sort_keys=True)+'\n').encode()
    for name, value in outputs.items():
        if args.write:
            (HERE / name).write_bytes(value)
        check((HERE / name).read_bytes() == value, 'stale ' + name)


if __name__ == '__main__':
    main()
