"""Static reproduction of three typed Exchange fields and two scheduled cancel writers."""
import argparse
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent
BASE = HERE.parent / 'RE-009-node115-abci-high-quorum-time'
spec = importlib.util.spec_from_file_location('quorum', BASE / 'verify.py')
q = importlib.util.module_from_spec(spec)
spec.loader.exec_module(q)
require = q.require

FRACTIONS, UTS, SCHEDULED = 0x5674390, 0x5679bf0, 0x5673cd0
DIRECT, BUFFER = 0x4d935f0, 0x4d933e0
STR = 0x57cf860
# Field name, wire key, key VA and sequence writer.
FIELDS = {
    FRACTIONS: ('fractions', b'extra_destination_fractions', 0x928fc9, 0x52c45b0),
    UTS: ('uts', b'uts', 0x92926e, 0x528b320),
    SCHEDULED: ('scheduled', b'user_to_scheduled_cancel', 0x929716, 0x52d03a0),
}
SIZES = {FRACTIONS: 280, UTS: 280, SCHEDULED: 298, DIRECT: 351, BUFFER: 518}
SITES = {a: [(key, literal), ('write_str', STR), ('collect_seq', seq)]
         for a, (_, key, literal, seq) in FIELDS.items()}
SITES[DIRECT] = [('write_map_len', 0x57ce100), ('write_array_len', 0x57ceba0),
                 (b't', 0x916818), ('write_str', STR), ('collect_str', 0x5307510),
                 (b'n', 0x9160e2), ('write_str', STR), ('write_uint', 0x57d00b0)]
SITES[BUFFER] = [('write_map_len', 0x57cdfd0), ('write_array_len', 0x57cee80),
                 ('collect_str', 0x5307170), ('write_uint', 0x57cfd20)] + [
                     ('do_reserve_and_handle', 0x5963a10)] * 4


def check(row, src, dst):
    a = row['start']
    require(len(src) == len(dst) == SIZES[a], 'extent')
    if a in FIELDS:
        require(src[38] == len(FIELDS[a][1]), 'key length')
    for field, (role, expected) in zip(row['relocations'], SITES[a], strict=True):
        offset = field['offset']
        kind = 2 if isinstance(role, bytes) else 4
        require((field['width'], field['type']) == (4, kind), 'unexpected field')
        require(field['compiled_destination'] == field['symbol_value'] + field['addend'] + 4
                and (kind == 2 or field['addend'] == -4), 'RELA expression')
        require(q.destination(src, row['compiled_va'], offset, kind)
                == field['compiled_destination'], 'compiler destination')
        require(q.destination(dst, a, offset, kind)
                == expected == field['target_destination'], 'node destination')
    verdict = q.compare(src, dst, row['relocations'])
    require(verdict['relocation_qualified'], 'unmasked bytes')
    return verdict


def identify(build, node, a, off):
    if a in FIELDS:
        name = FIELDS[a][0]
        needle = 'exchange_maps' + str(len(name)) + name
    else:
        needle = 'exchange_maps..ScheduledCancel'
    va, = [u for u, s in build.funcs.items() if needle in s.name and s['st_size'] == SIZES[a]]
    src, dst = build.body(va), node.body(a)
    refs = sorted((r['r_offset']-va, r, s) for r, s in build.rela if va <= r['r_offset'] < va+len(src))
    fields = []
    for (pos, r, sym), (role, target) in zip(refs, SITES[a], strict=True):
        source = sym['st_value'] + r['r_addend'] + 4
        info = {}
        if isinstance(role, bytes):
            for image, ref in [(build, source), (node, target)]:
                require(image.read('.rodata', ref, len(role)) == role, 'key content')
            role = role.decode()
        else:
            build.named(source, role)
            for label, image, dest in [('compiled', build, source), ('target', node, target)]:
                body = image.body(dest)
                info[label + '_helper'] = dict(length=len(body), sha256=q.sha(body),
                                               calls=image.calls(dest))
        fields.append(dict(offset=pos, width=4, type=r['r_info_type'], addend=r['r_addend'],
                           symbol=sym.name or '.rodata', symbol_value=sym['st_value'], role=role,
                           compiled_destination=source, target_destination=target, **info))
    row = dict(start=a, end=node.fdes[a]['end'], fde=node.fdes[a], compiled_va=va,
               symbol=build.funcs[va].name, source_offset=off, source_body_sha256=q.sha(src),
               target_body_sha256=q.sha(dst), relocations=fields)
    row.update(check(row, src, dst))
    print(f"{va:#x} -> {a:#x}, {row['raw_equal_bytes']}/{len(dst)} raw, "
          f"{row['equal_non_relocation_bytes']} unmasked equal")
    for r in fields:
        print(f"  +{r['offset']:#x} type {r['type']} {r['role']} "
              f"{r['compiled_destination']:#x} -> {r['target_destination']:#x}")
    return row, src


def constants(image, va):
    return {i.operands[-1].imm for i in image.instructions(va)
            if i.mnemonic in ('cmp', 'xor', 'mov') and i.operands[-1].type == q.capstone.CS_OP_IMM}


def bindings(build, node, rows):
    def dest(a, n):
        return rows[a]['relocations'][n]['compiled_destination']

    def edge(caller, site, target):
        require(any(i.address == site and i.mnemonic == 'call' and i.op_str == hex(target)
                    for i in node.instructions(caller)), 'wrong caller')

    for a, parent, site, child in [(FRACTIONS, 0x56795d0, 0x5480b7a, 0x5679911),
                                   (UTS, 0x5677a50, 0x5480d3a, 0x5677ca0),
                                   (SCHEDULED, SCHEDULED, 0x54810f9, None)]:
        edge(0x5480950, site, parent)
        edge(0x5481900, site + 0xfb0, parent)
        if child:
            edge(parent, child, a)

    string = dest(DIRECT, 3)
    require(dest(DIRECT, 6) == string and all(dest(a, 1) == string for a in FIELDS),
            'string specialization')
    marker, = [u for u in build.calls(string) if u in build.funcs and 'Marker5to_u8' in build.funcs[u].name]
    require(build.body(marker) == node.body(0x57d0b20), 'marker converter')
    for image, writer, conv in [(node, STR, 0x57d0b20), (build, string, marker)]:
        require({32, 256, 65536, 0xa0, 0xd9, 0xdb} <= constants(image, writer)
                and conv in image.calls(writer), 'string marker family')
    for a, time, number, text in [(DIRECT, 4, 7, STR), (BUFFER, 2, 3, 0x57cf5d0)]:
        for i, tags in [(0, {16, 65536, 0x80, 0xdf}), (1, {16, 65536, 0x90, 0xdd})]:
            for image, addr in [(node, SITES[a][i][1]), (build, dest(a, i))]:
                require(tags <= constants(image, addr), 'header tags')
        require(node.calls(SITES[a][time][1])[0] == text, 'native timestamp path')
        emit = build.calls(dest(a, time))[0]
        build.named(emit, 'write_str')
        require((emit == string) == (a == DIRECT), 'compiled timestamp path')
        require(dest(a, number) in build.calls(dest(UTS, 2))
                and SITES[a][number][1] in node.calls(FIELDS[UTS][3]), 'integer path')
    reserve = dest(BUFFER, 4)
    require(all(dest(BUFFER, n) == reserve for n in range(5, 8)), 'buffer growth')
    grow, = build.calls(reserve)
    build.named(grow, 'finish_grow')
    require(node.calls(0x5963a10) == [0x5963650] and build.sizes[grow] == node.sizes[0x5963650],
            'reserve destination')
    for a, (_, _, _, target) in FIELDS.items():
        rows[a]['sequence'] = check_sequence(build, node, dest(a, 2), target, string)
    for a in [DIRECT, BUFFER]:
        require(a in node.calls(FIELDS[SCHEDULED][3])
                and rows[a]['compiled_va'] in build.calls(dest(SCHEDULED, 2)), 'wrong scheduled row')


def check_sequence(build, node, source, target, string):
    # Both address tuple encoders take 20 bytes and emit 42 including the prefix.
    native = node.calls(target)
    for helper, writer in [(0x531fe80, STR), (0x5320910, 0x57cf5d0)]:
        require(helper in native and node.calls(helper)[-1] == writer, 'address tuple')
        ins = node.instructions(helper)
        require(any(i.op_str == 'esi, 0x2a' and ins[j+1].op_str == 'ecx, 0x14'
                    and ins[j+2].op_str == 'r8d, r8d' and ins[j+3].mnemonic == 'call'
                    for j, i in enumerate(ins)), 'hex formatter widths')
    build.named(source, '11collect_seq')
    calls = build.calls(source)
    def named(name):
        return [a for a in calls if a in build.funcs and name in build.funcs[a].name]
    pair = named('17serialize_element')
    require(len(pair) == 2, 'missing tuple path')
    for i, method in enumerate(pair):
        address = build.calls(method)[0]
        build.named(address, 'exchange_maps..Address')
        key_writer, = build.calls(address)
        build.named(key_writer, 'write_str')
        require((key_writer == string) == (i == 0), 'writer specialization')
    if target == 0x52c45b0:
        require(native.count(0x4e380c0) == 1 and native.count(0x57d00b0) == 1,
                'native f64 path')
        require(len(named('write_f64')) == 1 and len(named('write_uint')) == 2,
                'compiled f64 path')
    elif target == 0x528b320:
        require(0x4e380c0 not in native and native.count(0x57d00b0) == 2
                and native.count(0x57cfd20) == 2, 'native integer path')
        require(not named('write_f64') and len(named('write_uint')) == 4,
                'compiled integer path')
    return dict(compiled_calls=calls, target_calls=native, compiled_tuple=pair)


def measure(elf, node):
    build = q.Image(elf)
    rows, blob = {}, bytearray()
    for a in SIZES:
        rows[a], body = identify(build, node, a, len(blob))
        blob.extend(body)
    bindings(build, node, rows)
    return dict(target_sha256=q.SHA, records=list(rows.values()), bodies_sha256=q.sha(blob)), bytes(blob)


def controls(result, blob, node):
    rows = result['records']
    for index, row in enumerate(rows):
        offset, va = row['source_offset'], row['start']
        src, dst = blob[offset:offset+row['bytes']], node.body(va)
        for side in range(2):
            for i in range(len(src)):
                pair = [bytearray(src), bytearray(dst)]
                pair[side][i] ^= 1
                try:
                    check(row, *pair)
                except ValueError:
                    continue
                raise ValueError(f'accepted mutation at {va:#x}+{i}')
            for i, field in enumerate(row['relocations']):
                if va in FIELDS:
                    swap = (rows[(index+1) % 3]['relocations'][i] if i != 1
                            else rows[index]['relocations'][2])
                else:
                    candidates = [r for r in row['relocations'] if r['type'] == field['type']
                                  and r['target_destination'] != field['target_destination']]
                    swap = candidates[0]
                off = field['offset']
                dest = swap['target_destination' if side else 'compiled_destination']
                base = va if side else row['compiled_va']
                pair = [bytearray(src), bytearray(dst)]
                pair[side][off:off+4] = (dest-base-off-4).to_bytes(4, 'little', signed=True)
                require(q.compare(*pair, row['relocations'])['relocation_qualified'], 'swap shape')
                try:
                    check(row, *pair)
                except ValueError:
                    continue
                raise ValueError('accepted wrong key or wrong callee')
        print(f"{va:#x}: rejected {2*len(src)} byte mutations and {2*len(row['relocations'])} masked swaps")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    version = subprocess.check_output(['rustc', '+1.95.0', '-V'], text=True).strip()
    require(version == 'rustc 1.95.0 (59807616e 2026-04-14)', 'wrong toolchain')
    node = q.Image(q.TARGET.read_bytes(), True)
    print(HERE.name, q.SHA, version, flush=True)
    (q.ROOT / 'work').mkdir(exist_ok=True)
    cmd = ['cargo', '+1.95.0', 'rustc', '--release', '--offline', '--locked', '--target',
           q.TRIPLE, '--', '-C', 'link-arg=-Wl,--emit-relocs']
    for i in range(2):
        with tempfile.TemporaryDirectory(dir=q.ROOT / 'work') as folder:
            tmp = Path(folder)
            env = dict(os.environ, CARGO_HOME=str(tmp / 'home'), CARGO_TARGET_DIR=str(tmp / 'target'),
                       CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUSTFLAGS=f'--remap-path-prefix={q.ROOT}=/repo')
            print(' '.join(cmd), flush=True)
            subprocess.run(cmd, check=True, env=env, cwd=HERE / 'probe')
            elf = (tmp / 'target' / q.TRIPLE / 'release/exchange_maps').read_bytes()
        print('build', i+1, 'ELF', q.sha(elf))
        result, blob = measure(elf, node)
        if i == 0:
            baseline = result, blob
        else:
            require((result, blob) == baseline, 'two-build mismatch')
    controls(result, blob, node)
    for name, data in [('bodies.bin', blob), ('records.json', (json.dumps(result, indent=2, sort_keys=True)+'\n').encode())]:
        if args.write:
            (HERE / name).write_bytes(data)
        require((HERE / name).read_bytes() == data, name + ' drift')
        print(name, q.sha(data))


if __name__ == '__main__':
    main()
