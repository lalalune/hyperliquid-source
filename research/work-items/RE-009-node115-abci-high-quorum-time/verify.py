"""RE-009 #3923. Offline builds and static comparison of the htm writer chain."""
import argparse
import hashlib
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile

import capstone
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / 'tools'))
from byte_progress import compare, require
from fde_extents import eh_frame_records

SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
TARGET = ROOT / 'artifacts/node/115/hl-node'
TRIPLE = 'x86_64-unknown-linux-gnu'
CS = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
CS.detail = True
HISTORY, BUFFER, DIRECT = 0x4da9220, 0x5af8590, 0x5af8830
# Sites in instruction order. The two Time writers use different serializer types.
SITES = {
    HISTORY: (222, 'History', [('collect_seq', 0x52e6d40)]),
    BUFFER: (320, 'HeightTime', [(b'Time', 0x459f78), ('serialize_stamp', 0x52f9680)]
             + [('do_reserve_and_handle', 0x5963a10)] * 3),
    DIRECT: (237, 'HeightTime', [('write_map_len', 0x57ce100), ('write_array_len', 0x57ceba0),
             (b't', 0x93e631), ('write_str', 0x57cf860), (b'Time', 0x459f78),
             ('serialize_stamp', 0x52fd6d0)]),
}


def sha(data):
    return hashlib.sha256(data).hexdigest()


class Image:
    def __init__(self, data, node=False):
        self.data = data
        elf = ELFFile(io.BytesIO(data))
        self.sections = {k: elf.get_section_by_name(k) for k in ('.text', '.rodata')}
        if node:
            require(sha(data) == SHA, 'wrong #115 digest')
            self.fdes = {r['start']: r for r in eh_frame_records(data)[1]
                         if r['start'] >= 0x3d6b420}
            self.sizes = {a: r['end'] - a for a, r in self.fdes.items()}
        else:
            syms = elf.get_section_by_name('.symtab')
            self.funcs = {s['st_value']: s for s in syms.iter_symbols()
                          if s['st_info']['type'] == 'STT_FUNC' and s['st_size']}
            self.sizes = {a: s['st_size'] for a, s in self.funcs.items()}
            self.rela = [(r, syms.get_symbol(r['r_info_sym']))
                         for r in elf.get_section_by_name('.rela.text').iter_relocations()]

    def read(self, section, addr, n):
        s = self.sections[section]
        pos = addr - s['sh_addr']
        require(0 <= pos and pos + n <= s['sh_size'], f'{addr:#x} outside {section}')
        off = s['sh_offset'] + pos
        return self.data[off:off+n]

    def body(self, addr):
        return self.read('.text', addr, self.sizes[addr])

    def instructions(self, addr):
        body = self.body(addr)
        ins = list(CS.disasm(body, addr))
        require(sum(i.size for i in ins) == len(body), 'incomplete instruction decode')
        return ins

    def calls(self, addr):
        return [i.operands[0].imm for i in self.instructions(addr)
                if i.mnemonic == 'call' and i.operands[0].type == capstone.CS_OP_IMM]

    def named(self, addr, name):
        require(addr in self.funcs and name in self.funcs[addr].name, f'{addr:#x} expected {name}')


def destination(body, addr, off, kind):
    require(kind in (2, 4), 'relocation kind')
    prefix = b'\xe8' if kind == 4 else b'\x48\x8d'
    start = off - (1 if kind == 4 else 3)
    require(0 <= start and off + 4 <= len(body) and body.startswith(prefix, start),
            'expected direct call or RIP LEA')
    if kind == 2:
        require(body[off-1] & 0xc7 == 5, 'not RIP relative')
    return addr + off + 4 + int.from_bytes(body[off:off+4], 'little', signed=True)


def validate(row, source, target):
    size, _, sites = SITES[row['start']]
    require(len(source) == len(target) == size, 'extent mismatch')
    fields = row['relocations']
    require(len(fields) == len(sites), 'missing or extra relocation')
    for field, (role, expected) in zip(fields, sites):
        kind = 2 if isinstance(role, bytes) else 4
        require((field['type'], field['width'], field['addend']) == (kind, 4, -4), 'wrong RELA')
        require(field['target_destination'] == expected, 'wrong recorded target')
        require(field['role'] == (role.decode() if kind == 2 else role), 'wrong role')
        for body, base, dest in [(source, row['compiled_va'], field['compiled_destination']),
                                 (target, row['start'], expected)]:
            require(destination(body, base, field['offset'], kind) == dest, 'destination mismatch')
    metrics = compare(source, target, fields)
    require(metrics['relocation_qualified'], 'non-relocation difference')
    return metrics


def identify(build, node, addr, offset):
    size, name, sites = SITES[addr]
    candidates = [a for a, s in build.funcs.items() if s['st_size'] == size
                  and 'quorum_time..' + name in s.name and '9serialize' in s.name]
    require(len(candidates) == 1, 'ambiguous compiler function')
    va, = candidates
    src, dst = build.body(va), node.body(addr)
    fields = sorted((r['r_offset']-va, r, sym) for r, sym in build.rela
                    if va <= r['r_offset'] < va+size)
    output = []
    for (pos, r, sym), (role, native) in zip(fields, sites, strict=True):
        compiled = sym['st_value']
        if isinstance(role, bytes):
            for image, ref in [(build, compiled), (node, native)]:
                require(image.read('.rodata', ref, len(role)) == role, 'literal mismatch')
            label = role.decode()
            evidence = {}
        else:
            build.named(compiled, role)
            require(native in node.fdes, 'not a native FDE')
            label = role
            evidence = {k: {'size': image.sizes[a], 'sha256': sha(image.body(a)),
                            'calls': image.calls(a)}
                        for k, image, a in [('compiled_helper', build, compiled),
                                            ('target_helper', node, native)]}
        output.append(dict(offset=pos, type=r['r_info_type'], width=4, addend=r['r_addend'],
                           compiled_destination=compiled, target_destination=native,
                           role=label, symbol=sym.name, **evidence))
    row = dict(start=addr, end=addr+size, fde=node.fdes[addr], compiled_va=va,
               symbol=build.funcs[va].name, source_offset=offset, source_body_sha256=sha(src),
               target_body_sha256=sha(dst), relocations=output)
    row.update(validate(row, src, dst))
    return row, src


def check_chain(build, node, rows):
    """Distinguish generic instantiations using actual edges on both sides."""
    def refs(a):
        return [x['compiled_destination'] for x in rows[a]['relocations']]

    for parent in (0x5af9430, 0x5af9ac0):
        ins = node.instructions(parent)
        j, = [j for j, i in enumerate(ins) if i.mnemonic == 'call' and i.op_str == hex(HISTORY)]
        key = ins[j-9]
        require(key.mnemonic == 'lea' and node.read('.rodata', key.address+key.size+key.disp, 3)
                == b'htm' and ins[j-8].op_str == 'edx, 3'
                and ins[j-6].op_str == '0x57cf860' and ins[j-3].op_str == 'rsi, [r14 + 0x60]',
                'htm caller')
    seq, = refs(HISTORY)
    _, owned, reserve, *rest = refs(BUFFER)
    map_len, array_len, _, string, _, borrowed = refs(DIRECT)
    require(rest == [reserve, reserve] and owned != borrowed, 'writer alias')
    require(node.calls(0x52e6d40)[2:11] == [
        0x5324b20, 0x57ceba0, 0x57d00b0, DIRECT, 0x5324f50,
        0x5320e60, 0x57cee80, 0x57cfd20, BUFFER], 'native pair paths')
    for pair, uint in [(0x5324b20, 0x57d00b0), (0x5320e60, 0x57cfd20)]:
        require(node.calls(pair)[-2:] == [uint, uint], 'unsigned key')
    closures = [a for a in build.calls(seq) if a in build.funcs and 'try_for_each' in build.funcs[a].name]
    require(len(closures) == 2 and len(set(closures)) == 1, 'iterator paths')
    pair_calls = build.calls(closures[0])
    for j, writer in [(2, DIRECT), (4, BUFFER)]:
        build.named(pair_calls[j-1], 'write_uint')
        require(pair_calls[j] == rows[writer]['compiled_va'], 'wrong compiled value serializer')

    marker = build.calls(map_len)[0]
    build.named(marker, 'Marker5to_u8')
    require(build.body(marker) == node.body(0x57d0b20), 'marker conversion')
    for source, target, tags in [(map_len, 0x57ce100, {16, 65536, 0x80, 0xdf}),
                                 (array_len, 0x57ceba0, {16, 65536, 0x90, 0xdd}),
                                 (string, 0x57cf860, {32, 256, 65536, 0xa0, 0xd9, 0xdb})]:
        for image, va, convert in [(node, target, 0x57d0b20), (build, source, marker)]:
            constants = {op.imm for i in image.instructions(va) if i.mnemonic in ('cmp', 'xor', 'mov')
                         for op in i.operands if op.type == capstone.CS_OP_IMM}
            require(tags <= constants and convert in image.calls(va), 'MessagePack marker family')
    grow, = build.calls(reserve)
    build.named(grow, 'finish_grow')
    require(node.calls(0x5963a10) == [0x5963650] and build.sizes[grow] == node.sizes[0x5963650],
            'reserve destination')
    for stamp, native, collect, writer in [(borrowed, 0x52fd6d0, 0x5307510, 0x57cf860),
                                           (owned, 0x52f9680, 0x5307170, 0x57cf5d0)]:
        # The Time argument has length four and bypasses the ten-byte extension path.
        require(node.calls(native) == [collect, 0x5307050] and node.calls(collect)[0] == writer,
                'native newtype path')
        normal, ext = build.calls(stamp)
        build.named(normal, 'collect_str')
        build.named(ext, 'collect_str')
        emit = build.calls(normal)[0]
        build.named(emit, 'write_str')
        require((emit == string) == (stamp == borrowed), 'swapped timestamp writer')
        require(build.sizes[normal] == node.sizes[collect] == 337, 'collect_str extent')
        require(b'_ExtStru' in node.body(native) and b'\x63\x74' in node.body(native),
                'native extension check')
        ref = next(i for i in build.instructions(stamp) if 'rip' in i.op_str)
        require(build.read('.rodata', ref.address+ref.size+ref.disp, 10) == b'_ExtStruct',
                'compiled extension check')
    return dict(compiled_pair=closures[0], compiled_calls=pair_calls,
                target_sequence=0x52e6d40, target_calls=node.calls(0x52e6d40))


def measure(elf, node):
    build = Image(elf)
    blob = bytearray()
    rows = {}
    for a in SITES:
        row, code = identify(build, node, a, len(blob))
        rows[a] = row
        blob.extend(code)
        print(f"{a:#x} compiled {row['compiled_va']:#x}, {len(code)} B, "
              f"{row['raw_equal_bytes']} raw equal, {row['non_relocation_bytes']} unmasked equal")
        for r in row['relocations']:
            print(f"  +{r['offset']:#x} type {r['type']} {r['role']} "
                  f"{r['compiled_destination']:#x} -> {r['target_destination']:#x}")
    chain = check_chain(build, node, rows)
    return dict(packet=HERE.name, target_sha256=SHA, chain=chain,
                records=list(rows.values()), bodies_sha256=sha(blob)), bytes(blob)


def controls(row, source, target):
    for base in (source, target):
        for i in range(len(base)):
            changed = bytearray(base)
            changed[i] ^= 1
            try:
                if base is source:
                    validate(row, changed, target)
                else:
                    validate(row, source, changed)
            except ValueError:
                continue
            raise ValueError(f'accepted mutation at {i}')
    return 2 * len(source)


def rebuild(tmp):
    env = dict(os.environ, CARGO_HOME=str(tmp / 'home'), CARGO_TARGET_DIR=str(tmp / 'target'),
               CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUSTFLAGS=f'--remap-path-prefix={ROOT}=/repo')
    cmd = ['cargo', '+1.95.0', 'rustc', '--release', '--offline', '--locked', '--target',
           TRIPLE, '--', '-C', 'link-arg=-Wl,--emit-relocs']
    print(' '.join(cmd), flush=True)
    subprocess.run(cmd, check=True, env=env, cwd=HERE / 'probe')
    return (tmp / 'target' / TRIPLE / 'release/quorum_time').read_bytes()


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    version = subprocess.check_output(['rustc', '+1.95.0', '-V'], text=True).strip()
    require(version == 'rustc 1.95.0 (59807616e 2026-04-14)', 'wrong rustc')
    node = Image(TARGET.read_bytes(), True)
    print(HERE.name, SHA, version)
    (ROOT / 'work').mkdir(exist_ok=True)
    for i in range(2):
        with tempfile.TemporaryDirectory(dir=ROOT / 'work') as folder:
            elf = rebuild(Path(folder))
        print(f'build {i+1} ELF SHA-256 {sha(elf)}')
        result = measure(elf, node)
        if i == 0:
            baseline = result
        else:
            require(result == baseline, 'two-build mismatch')
    records, blob = result
    for row in records['records']:
        a, off = row['start'], row['source_offset']
        n = controls(row, blob[off:off+row['bytes']], node.body(a))
        print(f'{a:#x} rejected {n} single-byte mutations across both images')
    for name, data in [('bodies.bin', blob), ('records.json', (json.dumps(records, indent=2, sort_keys=True)+'\n').encode())]:
        if args.write:
            (HERE / name).write_bytes(data)
        require((HERE / name).read_bytes() == data, f'{name} drift')
        print(name, sha(data))


if __name__ == '__main__':
    main()
