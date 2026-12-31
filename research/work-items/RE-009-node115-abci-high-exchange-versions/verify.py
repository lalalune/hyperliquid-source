"""Reproduce the vpv outer field and both VersionTime row writers on #115."""
import argparse
import importlib.util
import io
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

FIELD, DIRECT, BUFFER = 0x56762d0, 0x55e7ed0, 0x55e83b0
SIZES = {FIELD: 286, DIRECT: 537, BUFFER: 603}
HEX = 'hex_display3hex'
SLOT, FORMATTER = 0x64e4d08, 0x2eabb50
STRING = ('write_str', 0x57cf860)
TIME = (b'Time', 0x459f78)
RESERVE = ('do_reserve_and_handle', 0x5963a10)
SITES = {
    FIELD: [(b'vpv', 0x92928a), STRING, ('collect_seq', 0x52845b0)],
    DIRECT: [('write_map_len', 0x57ce100), ('write_array_len', 0x57ceba0),
             (b'version', 0x92a5c4), STRING, (HEX, SLOT), STRING, (b'time', 0x459e8c),
             STRING, TIME, ('serialize_stamp', 0x52fd6d0), ('finish_grow', 0x5963650), RESERVE],
    BUFFER: [(HEX, SLOT), ('write_str', 0x57cf5d0), TIME, ('serialize_stamp', 0x52f9680)]
            + [RESERVE] * 6,
}


def relative(data, slot):
    """Only R_X86_64_RELATIVE with symbol zero resolves a local function here."""
    section = q.ELFFile(io.BytesIO(data)).get_section_by_name('.rela.dyn')
    for r in section.iter_relocations():
        if r['r_offset'] == slot:
            require(r['r_info_type'] == 8 and r['r_info_sym'] == 0, 'wrong dynamic relocation')
            return r['r_addend']
    raise ValueError('missing dynamic relocation')


def endpoint(body, va, pos, kind):
    if kind != 9:
        return q.destination(body, va, pos, kind)
    require(2 <= pos <= len(body)-4 and body[pos-2:pos] == b'\xff\x15', 'expected GOT call')
    return va + pos + 4 + int.from_bytes(body[pos:pos+4], 'little', signed=True)


def check(row, src, dst):
    a = row['start']
    require(len(src) == len(dst) == SIZES[a], 'extent')
    for field, (role, expected) in zip(row['relocations'], SITES[a], strict=True):
        pos = field['offset']
        kind = 9 if role == HEX else 2 if isinstance(role, bytes) else 4
        require((field['width'], field['type']) == (4, kind), 'unexpected field')
        require(field['role'] == (role.decode() if isinstance(role, bytes) else role), 'wrong role')
        if kind == 9:
            require(field['target_pointee'] == FORMATTER and field['addend'] == -4
                    and field['compiled_pointee'] == field['symbol_value'], 'GOT binding')
        else:
            require(field['compiled_destination'] == field['symbol_value'] + field['addend'] + 4
                    and (kind == 2 or field['addend'] == -4), 'RELA expression')
        require(endpoint(src, row['compiled_va'], pos, kind) == field['compiled_destination'],
                'compiler destination')
        require(endpoint(dst, a, pos, kind) == expected == field['target_destination'],
                'native destination')
    verdict = q.compare(src, dst, row['relocations'])
    require(verdict['relocation_qualified'], 'unmasked bytes')
    return verdict


def identify(build, node, a, off):
    needle = 'exchange_maps8versions' if a == FIELD else 'exchange_maps..VersionTime'
    va, = [u for u, s in build.funcs.items() if needle in s.name and s['st_size'] == SIZES[a]]
    src, dst = build.body(va), node.body(a)
    refs = sorted((r['r_offset']-va, r, s) for r, s in build.rela if va <= r['r_offset'] < va+len(src))
    fields = []
    for (pos, r, sym), (role, target) in zip(refs, SITES[a], strict=True):
        source = endpoint(src, va, pos, r['r_info_type'])
        info = {}
        if isinstance(role, bytes):
            for image, ref in [(build, source), (node, target)]:
                require(image.read('.rodata', ref, len(role)) == role, 'literal bytes')
            role = role.decode()
        elif role == HEX:
            info.update(compiled_pointee=relative(build.data, source),
                        target_pointee=relative(node.data, target))
            build.named(info['compiled_pointee'], role)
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


def bindings(build, node, rows):
    def dest(a, n):
        return rows[a]['relocations'][n]['compiled_destination']

    for caller, site, child in [(0x5480950, 0x5481645, 0x5675850),
                                 (0x5481900, 0x54825f5, 0x5675850),
                                 (0x5675850, 0x5675c5d, FIELD)]:
        require(any(i.address == site and i.mnemonic == 'call' and i.op_str == hex(child)
                    for i in node.instructions(caller)), 'wrong caller')
    calls = node.calls(0x52845b0)
    require(calls[2:11] == [0x531fe80, 0x57ceba0, 0x57d00b0, DIRECT, 0x5324f50,
                            0x5320910, 0x57cee80, 0x57cfd20, BUFFER], 'native sequence paths')
    closures = [a for a in build.calls(dest(FIELD, 2)) if a in build.funcs
                and 'try_for_each' in build.funcs[a].name]
    require(len(closures) == 2 and len(set(closures)) == 1, 'tree and ring paths')
    pair = closures[0]
    pair_calls = build.calls(pair)
    require(pair_calls[2:6] == [dest(FIELD, 1), rows[DIRECT]['compiled_va'],
                              dest(BUFFER, 1), rows[BUFFER]['compiled_va']], 'compiled pair paths')
    rows[FIELD]['pair'] = dict(closure=pair, calls=pair_calls)
    for image, funcs, slot in [(node, [DIRECT, BUFFER, 0x531fe80, 0x5320910], SLOT),
                               (build, [rows[DIRECT]['compiled_va'], rows[BUFFER]['compiled_va'],
                                        pair], dest(DIRECT, 4))]:
        for va in funcs:
            ins = image.instructions(va)
            require(any(i.op_str == 'esi, 0x2a' and ins[j+1].op_str == 'ecx, 0x14'
                        and ins[j+2].op_str == 'r8d, r8d' and ins[j+3].mnemonic == 'call'
                        and ins[j+3].address + ins[j+3].size + ins[j+3].disp == slot
                        for j, i in enumerate(ins)), 'hex slot and widths')
    require(dest(FIELD, 1) == dest(DIRECT, 3) == dest(DIRECT, 5) == dest(DIRECT, 7)
            and dest(BUFFER, 1) != dest(FIELD, 1), 'string writer')
    marker = build.calls(dest(DIRECT, 0))[0]
    build.named(marker, 'Marker5to_u8')
    require(build.body(marker) == node.body(0x57d0b20), 'marker conversion')
    for index, tags in [(0, {16, 65536, 0x80, 0xdf}), (1, {16, 65536, 0x90, 0xdd}),
                        (3, {32, 256, 65536, 0xa0, 0xd9, 0xdb})]:
        for image, va in [(build, dest(DIRECT, index)), (node, SITES[DIRECT][index][1])]:
            constants = {i.operands[-1].imm for i in image.instructions(va)
                         if i.mnemonic in ('cmp', 'xor', 'mov')
                         and i.operands[-1].type == q.capstone.CS_OP_IMM}
            require(tags <= constants, 'wrong marker family')
    for a, stamp, text, collect in [(DIRECT, 9, 3, 0x5307510), (BUFFER, 3, 1, 0x5307170)]:
        require(node.calls(SITES[a][stamp][1])[0] == collect and
                node.calls(collect)[0] == SITES[a][text][1], 'native Time writer')
        normal = build.calls(dest(a, stamp))[0]
        build.named(normal, 'collect_str')
        require(build.calls(normal)[0] == dest(a, text), 'compiled Time writer')
    require(all(dest(BUFFER, i) == dest(DIRECT, 11) for i in range(4, 10))
            and build.calls(dest(DIRECT, 11)) == [dest(DIRECT, 10)]
            and node.calls(0x5963a10) == [0x5963650], 'reserve path')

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
                off = field['offset']
                key = 'target_destination' if side else 'compiled_destination'
                if field['type'] == 9:
                    dest = field[key] + 8
                else:
                    dest = next(r[key] for w in rows for r in w['relocations']
                                if r['type'] == field['type'] and r[key] != field[key])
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
