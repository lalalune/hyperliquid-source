"""RE-011 #3918. Rebuild the signed transaction collection's prefix guard."""
import argparse
import json
from pathlib import Path
import re
import runpy
import shutil
import struct
import subprocess
import tempfile

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
LIST = HERE.parent / 'RE-011-node115-evm-signed-list-1768fe0'
model = runpy.run_path(str(LIST / 'verify.py'))
WIRE, CARGO = model['WIRE'], model['CARGO']
check, sha, i32, relocations = (model[k] for k in ('check', 'sha', 'i32', 'relocations'))
DIGEST = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
NODE = ROOT / 'artifacts/node/115/hl-node'
GUARD = 'InPlaceDrop$LT$evm_signed_list..SignedWire$GT$'
DROP = 'drop_in_place$LT$evm_signed_list..SignedWire$GT$'
UNITS = {'prefix': (0x1768f50, 0x1768fd7, 4), 'element': (0x1768cd0, 0x1768f4d, 8)}
ROLES = {
    0x1768cd0: (4, DROP),
    0x63f0a50: (4, '_Unwind_Resume'),
    0x64df4c0: (9, 'panicking16panic_in_cleanup'),
    0x64df4a0: (9, '_rjem_sdallocx'),
    0x481360: (2, '.rodata._ZN4core3ptr'),
}
SLOTS = {0x64df4c0: 0x1680cab, 0x64df4a0: 0x635de30}


def function(elf, name):
    sym, = elf.get_section_by_name('.symtab').get_symbol_by_name(name)
    section = elf.get_section(sym['st_shndx'])
    check(section.name == '.text.' + name and sym['st_info']['type'] == 'STT_FUNC'
          and sym['st_value'] == 0 and section.data_size == sym['st_size'], 'STT_FUNC')
    return name, section.data(), relocations(elf, section.name)


def extract(deps):
    result = {}
    for path in deps.glob('evm_signed_list-*.evm_signed_list-*.rcgu.o.rcgu.o'):
        with path.open('rb') as f:
            elf = ELFFile(f)
            for section in elf.iter_sections():
                if not section.name.startswith('.text.') or GUARD not in section.name:
                    continue
                check(not result, 'ambiguous prefix')
                name = section.name[len('.text.'):]
                result['prefix'] = function(elf, name)
                element, = {r['object_symbol'] for r in result['prefix'][2]
                            if DROP in r['object_symbol']}
                result['element'] = function(elf, element)
                table = '.rodata.' + element
                result['table'] = (elf.get_section_by_name(table).data(), relocations(elf, table))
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
        for key, (a, b, _) in UNITS.items():
            check([(s, e) for s, e in fdes if s < b and a < e] == [(a, b)], 'FDE ' + key)
            out[key] = at(a, b-a)
        dyn = elf.get_section_by_name('.rela.dyn')
        bindings = [(s, k, d) for s, k, d in struct.iter_unpack('<QQq', dyn.data()) if s in SLOTS]
        check(sorted(bindings) == sorted((s, 8, d) for s, d in SLOTS.items()), 'RELATIVE')
        plt = at(0x63f0a50, 6)
        check(plt[:2] == b'\xff\x25', 'resume PLT')
        rel = elf.get_section_by_name('.rela.plt')
        info, = [info for s, info, a in struct.iter_unpack('<QQq', rel.data())
                 if s == 0x63f0a56+i32(plt, 2) and a == 0]
        sym = elf.get_section(rel['sh_link']).get_symbol(info >> 32)
        check(info & 0xffffffff == 7 and sym.name == '_Unwind_Resume', 'resume import')
        call = at(0x17691f1, 5)
        check(call[0] == 0xe8 and 0x17691f6+i32(call, 1) == 0x1768f50, 'prefix caller')
        out['table'] = at(0x481360, 16)
        return out


def compare(candidate, node):
    bindings, result = {}, {}
    for key, (start, end, count) in UNITS.items():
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

    caller = json.loads((LIST / 'records.json').read_text())
    check(caller['node_sha256'] == DIGEST and
          caller['destinations'].get(candidate['prefix'][0]) == UNITS['prefix'][0],
          'signed list caller symbol')
    name = candidate['element'][0]
    check(bindings[name] == 0x1768cd0 and bindings['.rodata.' + name] == 0x481360,
          'element dependency')
    raw, jumps = candidate['table']
    check(raw == bytes(16) and len(jumps) == 4, 'table size')
    for index, row in enumerate(jumps):
        offset = row['addend'] - index*4
        check(row['kind'] == 2 and row['offset'] == index*4
              and row['object_symbol'] == '.text.' + name
              and 0 <= offset < len(node['element'])
              and 0x1768cd0+offset == 0x481360+i32(node['table'], index*4), 'jump entry')
    return dict(node_sha256=DIGEST, windows={'prefix': result['prefix']},
                element_control=result['element'], destinations=bindings, relative_slots=SLOTS,
                jumps=jumps, table_hex=node['table'].hex(), caller=0x17691f1)


def builds():
    (ROOT / 'work').mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir=ROOT / 'work') as tmp:
        base = Path(tmp)
        # Cargo gives path dependencies outside the workspace an absolute
        # identity. Stage the identical Rust files under one workspace so the
        # mangled symbols stay reproducible in different checkout directories.
        crate = base / LIST.name
        crate.mkdir()
        (crate / WIRE.name).mkdir()
        for name in ['Cargo.lock', 'main.rs']:
            shutil.copyfile(LIST / name, crate / name)
        shutil.copyfile(WIRE / 'lib.rs', crate / WIRE.name / 'lib.rs')
        (crate / WIRE.name / 'Cargo.toml').write_text(
            (WIRE / 'Cargo.toml').read_text().replace('[workspace]', ''))
        (crate / 'Cargo.toml').write_text(
            (LIST / 'Cargo.toml').read_text().replace('../' + WIRE.name, WIRE.name))
        source = (LIST / 'lib.rs').read_text()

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
        for label, old, new in [
            ('wide signature', 'pub r: [u64; 4]', 'pub r: [u64; 6]'),
            ('reverse iteration', 't.into_iter().map', 't.into_iter().rev().map'),
        ]:
            check(source.count(old) == 1, 'source anchor')
            other = build(source.replace(old, new))
            check(not other or candidate['prefix'][1] != other['prefix'][1], label)
            print(label, 'rejected:', 'different body' if other else 'no in-place guard')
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
    for label, key, pos in [('stride', 'prefix', 57), ('element call', 'prefix', 65),
                            ('unwind call', 'prefix', 125), ('element opcode', 'element', 0),
                            ('element table', 'table', 4)]:
        bad = node.copy()
        buf = bytearray(node[key])
        buf[pos] ^= 1
        bad[key] = bytes(buf)
        try:
            compare(candidate, bad)
        except ValueError as err:
            print(label, 'rejected:', err)
        else:
            raise ValueError('accepted ' + label)
    outputs = {'prefix.bin': candidate['prefix'][1]}
    outputs['records.json'] = (json.dumps(result, indent=2, sort_keys=True)+'\n').encode()
    for name, value in outputs.items():
        if args.write:
            (HERE / name).write_bytes(value)
        check((HERE / name).read_bytes() == value, 'stale ' + name)


if __name__ == '__main__':
    main()
