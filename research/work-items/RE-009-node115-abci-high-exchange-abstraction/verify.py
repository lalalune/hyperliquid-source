"""Reproduce the two Exchange abstraction field writers and both enum dispatch tables."""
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

FIELD, INLINE, DIRECT, BUFFER = 0x5675cd0, 0x5673b90, 0x4d93a20, 0x4d93c70
SIZES = {FIELD: 92, INLINE: 167, DIRECT: 127, BUFFER: 788}
FIELDS = {FIELD: DIRECT, INLINE: BUFFER}
TABLE = 'jump_table'
ENUM = 'exchange_maps..Abstraction'
STRING = ('write_str', 0x57cf860)
RESERVE = ('do_reserve_and_handle', 0x5963a10)
SITES = {
    FIELD: [(b'a', 0x929556), STRING, (ENUM, DIRECT)],
    INLINE: [(ENUM, BUFFER), RESERVE, RESERVE],
    DIRECT: [(TABLE, 0x915198), (b'e', 0x91679f), (b'p', 0x9166ba),
             (b'z', 0x9167a1), (b'u', 0x9167a2), (b'i', 0x9167a0), STRING],
    BUFFER: [(TABLE, 0x9151c0)] + [RESERVE] * 10,
}
ARMS = {DIRECT: [0x27, 0x4b, 0x39, 0x42, 0x30], BUFFER: [0x1a, 0xd8, 0x7c, 0xaa, 0x4b]}


def endpoint(body, va, pos, kind, role):
    if role != ENUM:
        return q.destination(body, va, pos, kind)
    require(kind == 4 and 1 <= pos <= len(body)-4 and body[pos-1] == 0xe9,
            'expected PLT32 tail jump')
    return va + pos + 4 + int.from_bytes(body[pos:pos+4], 'little', signed=True)


def dispatch(image, va, base, a, compiled):
    table = image.read('.rodata', base, 20)
    ins = image.instructions(va)
    starts = {i.address: j for j, i in enumerate(ins)}
    entries = []
    if compiled:
        elf = q.ELFFile(io.BytesIO(image.data))
        symtab = elf.get_section_by_name('.symtab')
        refs = {r['r_offset']: r for r in elf.get_section_by_name('.rela.rodata').iter_relocations()
                if base <= r['r_offset'] < base+20}
        require(len(refs) == 5, 'table RELA count')
    for off in range(0, 20, 4):
        disp = int.from_bytes(table[off:off+4], 'little', signed=True)
        arm = base + disp
        require(arm in starts, 'table leaves function or lands inside instruction')
        j = starts[arm]
        entry = dict(slot=base+off, displacement=disp, destination=arm, offset=arm-va)
        if compiled:
            r = refs[base+off]
            s = symtab.get_symbol(r['r_info_sym'])
            entry.update(type=r['r_info_type'], symbol_value=s['st_value'], addend=r['r_addend'])
        if a == DIRECT:
            first = ins[j]
            require(first.mnemonic == 'lea' and 'rsi, [rip' in first.op_str, 'arm literal')
            ref = first.address + first.size + first.disp
            entry.update(literal=ref, tag=image.read('.rodata', ref, 1).decode())
        else:
            writes = [i.operands[-1].imm for i in ins[j:j+14]
                      if i.mnemonic == 'mov' and i.op_str.startswith('byte ptr [rcx + rsi],')]
            require(len(writes) == 2 and writes[0] == 0xa1, 'inline fixstr')
            entry['tag'] = chr(writes[1])
        entries.append(entry)
    return entries


def verify_table(entries, a):
    for entry, offset, tag in zip(entries, ARMS[a], 'eizup', strict=True):
        require((entry['offset'], entry['tag']) == (offset, tag), 'wrong arm')
        if 'type' in entry:
            require(entry['type'] == 2 and entry['symbol_value'] + entry['addend'] - entry['slot']
                    == entry['displacement'], 'table PC32 expression')


def check(row, src, dst):
    a = row['start']
    require(len(src) == len(dst) == SIZES[a], 'extent')
    for field, (role, expected) in zip(row['relocations'], SITES[a], strict=True):
        pos = field['offset']
        kind = 2 if isinstance(role, bytes) or role == TABLE else 4
        require((field['width'], field['type']) == (4, kind), 'unexpected field')
        require(field['role'] == (role.decode() if isinstance(role, bytes) else role), 'wrong role')
        require(field['compiled_destination'] == field['symbol_value'] + field['addend'] + 4
                and (kind == 2 or field['addend'] == -4), 'RELA expression')
        require(endpoint(src, row['compiled_va'], pos, kind, role) == field['compiled_destination'],
                'compiler destination')
        require(endpoint(dst, a, pos, kind, role) == expected == field['target_destination'],
                'native destination')
        if role == TABLE:
            for label, base in [('target', a), ('compiled', row['compiled_va'])]:
                entries = field[label + '_table']
                verify_table(entries, a)
                address = field[label + '_destination']
                for i, entry in enumerate(entries):
                    require(entry['slot'] == address + 4*i and
                            entry['destination'] == address + entry['displacement']
                            == base + entry['offset'], 'jump table destination')
                    require(('type' in entry) == (label == 'compiled'), 'table provenance')
    verdict = q.compare(src, dst, row['relocations'])
    require(verdict['relocation_qualified'], 'unmasked bytes')
    return verdict


def identify(build, node, a, off):
    needle = 'exchange_maps11abstraction' if a in FIELDS else 'exchange_maps..Abstraction'
    va, = [u for u, s in build.funcs.items() if needle in s.name and s['st_size'] == SIZES[a]]
    src, dst = build.body(va), node.body(a)
    refs = sorted((r['r_offset']-va, r, s) for r, s in build.rela if va <= r['r_offset'] < va+len(src))
    fields = []
    for (pos, r, sym), (role, target) in zip(refs, SITES[a], strict=True):
        source = endpoint(src, va, pos, r['r_info_type'], role)
        info = {}
        if isinstance(role, bytes):
            for image, ref in [(build, source), (node, target)]:
                require(image.read('.rodata', ref, len(role)) == role, 'literal bytes')
            role = role.decode()
        elif role == TABLE:
            info.update(compiled_table=dispatch(build, va, source, a, True),
                        target_table=dispatch(node, a, target, a, False))
            for key in ['compiled_table', 'target_table']:
                verify_table(info[key], a)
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
    for caller, site, child in [(0x5480950, 0x5480bbe, 0x52b2230),
                                 (0x5481900, 0x5481b6e, 0x52b2230),
                                 (0x52b2230, 0x52b24b6, 0x54a8880),
                                 (0x52b2230, 0x52b262f, 0x54a8da0),
                                 (0x54a8880, 0x54a8c29, FIELD),
                                 (0x54a8da0, 0x54a91fb, INLINE),
                                 (0x53cc5d0, 0x53cc7db, DIRECT),
                                 (0x53cbd50, 0x53cbfb3, BUFFER)]:
        require(any(i.address == site and i.mnemonic == 'call' and i.op_str == hex(child)
                    for i in node.instructions(caller)), 'wrong caller')
    for caller, text in [(0x5480950, b'ust'), (0x5481900, b'ust'),
                         (0x53cc5d0, b'abstraction'), (0x53cbd50, b'abstraction')]:
        require(any(i.mnemonic == 'lea' and 'rip' in i.op_str and
                    node.read('.rodata', i.address+i.size+i.disp, len(text)) == text
                    for i in node.instructions(caller)), 'field context')

    def dest(a, n):
        return rows[a]['relocations'][n]['compiled_destination']

    require(dest(FIELD, 2) == rows[DIRECT]['compiled_va'] and
            dest(INLINE, 0) == rows[BUFFER]['compiled_va'], 'wrong tail target')
    writer = dest(FIELD, 1)
    require(dest(DIRECT, 6) == writer, 'shared string writer')
    marker, = [u for u in build.calls(writer) if u in build.funcs and 'Marker5to_u8' in build.funcs[u].name]
    require(build.body(marker) == node.body(0x57d0b20), 'marker conversion')
    for image, va, convert in [(build, writer, marker), (node, 0x57cf860, 0x57d0b20)]:
        tags = {i.operands[-1].imm for i in image.instructions(va)
                if i.mnemonic in ('cmp', 'xor', 'mov') and i.operands[-1].type == q.capstone.CS_OP_IMM}
        require({32, 256, 65536, 0xa0, 0xd9, 0xdb} <= tags and convert in image.calls(va),
                'MessagePack string markers')
    reserve = dest(INLINE, 1)
    require(dest(INLINE, 2) == reserve and all(dest(BUFFER, i) == reserve for i in range(1, 11)),
            'reserve aliases')
    grow, = build.calls(reserve)
    build.named(grow, 'finish_grow')
    require(node.calls(0x5963a10) == [0x5963650] and build.sizes[grow] == node.sizes[0x5963650],
            'reserve destination')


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
    for name, data in [('bodies.bin', blob), ('records.json', (json.dumps(result, indent=2)+'\n').encode())]:
        if args.write:
            (HERE / name).write_bytes(data)
        require((HERE / name).read_bytes() == data, name + ' drift')
        print(name, q.sha(data))


if __name__ == '__main__':
    main()
