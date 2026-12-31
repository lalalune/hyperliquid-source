"""RE-009 #3923. Static comparison of four ABCI state maps and validator profile."""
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


# Roles in instruction order. Each address is a node VA, never linker input.
PROFILE, REFERRAL, GENESIS, SUPPLY = 0x4da9f80, 0x4daa060, 0x4da94e0, 0x4da9cc0
VALUE, DIRECT, BUFFER = 0x51a94e0, 0x4d77b00, 0x4d77e00
# parent, call site, field key, row size, collect_seq
MAPS = {
    PROFILE: (0x56751e0, 0x56753db, b'validator_to_profile', 112, 0x52be510),
    REFERRAL: (0x56795d0, 0x5679a5f, b'code_to_referrer', 48, 0x52d1910),
    GENESIS: (0x5aefeb0, 0x5af0133, b'token_to_genesises', 96, 0x52b0aa0),
    SUPPLY: (0x5aefeb0, 0x5af0174, b'token_to_max_supply', 16, 0x52ece40),
}
SIZES = dict(zip([*MAPS, VALUE, DIRECT, BUFFER], [219, 233, 233, 218, 630, 760, 1083]))
HEADER = ('write_map_len', 0x57ce100)
ARRAY = ('write_array_len', 0x57ceba0)
STRING = ('write_str', 0x57cf860)
EXISTING = (b'existing_token_balances', 0x916b2a)
SITES = {a: [('collect_seq', row[-1])] for a, row in MAPS.items()}
SITES[VALUE] = [
    HEADER, ARRAY, (b'node_ip', 0x91f90b), STRING, HEADER, (b'Ip', 0x93a200), STRING,
    ('Ipv4Addr', 0x50a26e0), (b'name', 0x45a108), STRING, STRING,
    (b'description', 0x91e534), STRING, STRING, (b'delegations_disabled', 0x91f912),
    STRING, ('serialize_bool', 0x52eff10), (b'commission_bps', 0x91f926), STRING,
    ('write_uint', 0x57d00b0), ('serialize_field', 0x520cd30)]
SITES[DIRECT] = [
    HEADER, ARRAY, (b'user_balances', 0x916b1d), STRING, ('collect_seq', 0x52d3e50),
    EXISTING, STRING, ('collect_seq', 0x52ece40), (b'blacklist_users', 0x916b41),
    STRING, ('collect_seq', 0x52ca1d0)]
SITES[BUFFER] = [
    ('collect_seq', 0x52cedd0), EXISTING, ('collect_seq', 0x52a7860),
    ('collect_seq', 0x52808c0)] + [('do_reserve_and_handle', 0x5963a10)] * 7


def destination(code, base, offset, kind, vector):
    # Instruction boundaries and relocation positions are checked separately in measure.
    if kind == 4:
        require(code[offset-1] == 0xe8, 'expected direct call')
    else:
        prefix = b'\x0f\x10\x05' if vector else b'\x48\x8d\x35'
        require(code[offset-3:offset] == prefix, 'wrong RIP data instruction')
    return base + offset + 4 + int.from_bytes(code[offset:offset+4], 'little', signed=True)


def validate(row, source, target):
    a = row['start']
    require(len(source) == len(target) == SIZES[a] == row['end']-a, 'extent')
    for field, (role, expected) in zip(row['relocations'], SITES[a], strict=True):
        kind = 2 if isinstance(role, bytes) else 4
        require((field['width'], field['type']) == (4, kind), 'relocation kind')
        require(field['role'] == (role.decode() if kind == 2 else role), 'role')
        compiled = field['symbol_value'] + field['addend'] + 4
        require(compiled == field['compiled_destination'] and
                expected == field['target_destination'], 'RELA expression or native endpoint')
        for body, base, dest in [(source, row['compiled_va'], compiled), (target, a, expected)]:
            require(destination(body, base, field['offset'], kind, a == BUFFER) == dest,
                    'wrong destination')
    verdict = compare(source, target, row['relocations'])
    require(verdict['relocation_qualified'], 'non-relocation difference')
    return verdict


def operands(image, addr):
    for i in image.instructions(addr):
        if i.mnemonic == 'call':
            require(i.imm_size == 4 and i.bytes[0] == 0xe8, 'indirect call')
            yield (i.address-addr+i.imm_offset, 4, i.operands[0].imm)
        elif 'rip' in i.op_str:
            require(i.disp_size == 4 and i.mnemonic in ('lea', 'movups'), 'unexpected RIP use')
            yield (i.address-addr+i.disp_offset, 2, i.address+i.size+i.disp)


def bind_callers(build, node):
    """Select the four monomorphizations by caller key, independently of target bytes."""
    outer, = [a for a, s in build.funcs.items() if 'state_maps..Fields' in s.name]
    selected = {}
    for image in (build, node):
        for a, (parent, site, key, _, _) in MAPS.items():
            current = None
            hits = []
            caller = parent if image is node else outer
            for i in image.instructions(caller):
                if i.mnemonic == 'lea' and 'rip' in i.op_str:
                    current = i.address+i.size+i.disp
                    continue
                if current is None or i.mnemonic != 'call':
                    continue
                if image.read('.rodata', current, len(key)) == key:
                    hits.append((i.address, i.operands[0].imm))
                if len(hits) == 2:
                    break
            (_, writer), (call, callee) = hits
            if image is node:
                require((writer, call, callee) == (STRING[1], site, a), 'node caller')
            else:
                build.named(writer, 'write_str')
                build.named(callee, 'state_maps..Rows')
                selected[a] = callee
    for a, ty in [(VALUE, 'Profile'), (DIRECT, 'Genesis'), (BUFFER, 'Genesis')]:
        selected[a], = [v for v, s in build.funcs.items()
                        if 'state_maps..'+ty in s.name and s['st_size'] == SIZES[a]]
    require(len(set(selected.values())) == len(SIZES), 'reused body')
    return selected


def identify(build, node, a, va, offset):
    src, dst = build.body(va), node.body(a)
    refs = sorted((r['r_offset']-va, r, sym) for r, sym in build.rela
                  if va <= r['r_offset'] < va+len(src))
    fields = []
    for (pos, r, sym), left, right, (role, native) in zip(
            refs, operands(build, va), operands(node, a), SITES[a], strict=True):
        compiled = sym['st_value'] + r['r_addend'] + 4
        kind = r['r_info_type']
        require(left == (pos, kind, compiled) and right == (pos, kind, native), 'decoded operands')
        info = {}
        if isinstance(role, bytes):
            for image, ref in [(build, compiled), (node, native)]:
                require(image.read('.rodata', ref, len(role)) == role, 'literal content')
            role = role.decode()
        else:
            build.named(compiled, role)
            for label, image, dest in [('compiled', build, compiled), ('target', node, native)]:
                info[label+'_helper'] = dict(length=image.sizes[dest], sha256=sha(image.body(dest)),
                                             calls=image.calls(dest))
        fields.append(dict(offset=pos, type=kind, width=4, addend=r['r_addend'],
                           symbol=sym.name or f"section {sym['st_shndx']}", symbol_value=sym['st_value'],
                           role=role, compiled_destination=compiled, target_destination=native, **info))
    row = dict(start=a, end=node.fdes[a]['end'], fde=node.fdes[a], compiled_va=va,
               symbol=build.funcs[va].name, source_offset=offset, source_body_sha256=sha(src),
               target_body_sha256=sha(dst), relocations=fields)
    row.update(validate(row, src, dst))
    return row, src


def constants(image, va):
    return {i.operands[-1].imm for i in image.instructions(va)
            if i.mnemonic in ('cmp', 'xor', 'mov', 'or') and i.operands[-1].type == capstone.CS_OP_IMM}


def check_chain(build, node, rows):
    """Distinguish sequence specializations by their row writers on both paths."""
    for image, side in [(build, 'compiled'), (node, 'target')]:
        def dest(a, n=0):
            return rows[a]['relocations'][n][side+'_destination']

        def entry(a):
            return a if image is node else rows[a]['compiled_va']

        def edges(a, *callees):
            calls = iter(image.calls(a))
            require(all(c in calls for c in callees), f'{side} wrong call order at {a:#x}')

        def literal(a, key):
            return any(image.read('.rodata', i.address+i.size+i.disp, len(key)) == key
                       for i in image.instructions(a) if i.mnemonic == 'lea' and 'rip' in i.op_str)

        string, number, array = dest(VALUE, 3), dest(VALUE, 19), dest(VALUE, 1)
        for n, tags in [(0, {16, 65536, 0x80, 0xdf}), (1, {16, 65536, 0x90, 0xdd}),
                        (3, {32, 256, 65536, 0xa0, 0xd9, 0xdb}), (16, {0xc2}),
                        (19, {256, 65536, 0xcc, 0xcf})]:
            require(tags <= constants(image, dest(VALUE, n)), 'wrong MessagePack markers')
        for a in [VALUE, DIRECT, BUFFER]:
            for n, site in enumerate(SITES[a]):
                if site in (HEADER, ARRAY, STRING):
                    require(dest(a, n) == dest(VALUE, SITES[VALUE].index(site)), 'writer mismatch')
        ip, signer = dest(VALUE, 7), dest(VALUE, 20)
        edges(ip, number, array, number, number, number, string)
        require(literal(ip, b'00010203040506070809') and 4 in constants(image, ip), 'IPv4')
        require(literal(signer, b'signer') and image.calls(signer) == [string], 'signer key')
        address, = [i.operands[0].imm for i in image.instructions(signer)
                    if i.mnemonic == 'jmp' and i.operands[0].type == capstone.CS_OP_IMM
                    and i.operands[0].imm in image.sizes]
        require(42 in constants(image, address) and image.calls(address) == [string], 'address')
        if image is node:
            require(literal(signer, b'Address') and 20 in constants(image, address), 'native newtype')
            addr, uint_key, uint_value = 0x531fe80, 0x531f560, 0x531fff0
            edges(addr, array, number, string)
            require({42, 20} <= constants(image, addr), 'address tuple')
            edges(dest(REFERRAL), 0x53240d0, addr, 0x5322bb0, 0x5320910)
            edges(0x53240d0, array, number, string)
            edges(dest(DIRECT, 10), 0x5138730, string, 0x57cf5d0)
            edges(dest(BUFFER, 3), 0x5138730, 0x57cf5d0, 0x57cf5d0)
            for seq, pair in [(dest(BUFFER), 0x5310810), (dest(BUFFER, 2), 0x5315e20)]:
                edges(seq, 0x57cee80, pair, pair)
            edges(0x5310810, 0x5320910, 0x5320130)
            edges(0x5315e20, 0x53206b0, 0x5320130)
        else:
            build.named(address, 'state_maps..Hex')
            require(literal(address, b'0123456789abcdef'), 'compiled hex')
            def elements(seq):
                return [v for v in build.calls(seq) if v in build.funcs
                        and 'serialize_element' in build.funcs[v].name]

            addr, buffered_addr = elements(dest(PROFILE))
            uint_key, buffered_uint = elements(dest(GENESIS))
            uint_value = uint_key
            edges(addr, array, number, address)
            edges(dest(REFERRAL), string, addr, buffered_addr)
            buffered_hex = build.calls(buffered_addr)[-1]
            build.named(buffered_hex, 'state_maps..Hex')
            edges(dest(DIRECT, 10), address, buffered_hex)
            edges(dest(BUFFER, 3), buffered_hex, buffered_hex)
            for seq, key in [(dest(BUFFER), buffered_addr), (dest(BUFFER, 2), buffered_uint)]:
                pair = build.calls(seq)[1]
                edges(seq, pair, pair)
                edges(pair, key, buffered_uint)
        for unsigned in (uint_key, uint_value):
            require(image.calls(unsigned) == [array, number, number], 'unsigned tuple')
        edges(dest(PROFILE), array, addr, entry(VALUE))
        edges(dest(GENESIS), array, uint_key, entry(DIRECT), entry(BUFFER))
        edges(dest(SUPPLY), array, uint_key, uint_value)
        edges(dest(DIRECT, 4), array, addr, uint_value)
        require(dest(SUPPLY) == dest(DIRECT, 7), 'shared token balances')
        reserve = dest(BUFFER, 4)
        require(all(dest(BUFFER, n) == reserve for n in range(5, 11)), 'buffer growth')
        grow, = image.calls(reserve)
        if image is build:
            build.named(grow, 'finish_grow')
        else:
            require(grow == 0x5963650, 'native growth')
        require(len({dest(a) for a in MAPS}) == 4, 'aliased sequences')


def measure(elf, node):
    build = Image(elf)
    blob = bytearray()
    rows = {}
    for a, va in bind_callers(build, node).items():
        row, code = identify(build, node, a, va, len(blob))
        rows[a] = row
        blob.extend(code)
        print(f"{a:#x} compiled {va:#x}, {len(code)} B, "
              f"{row['raw_equal_bytes']} raw equal, {row['non_relocation_bytes']} unmasked equal")
        for r in row['relocations']:
            print(f"  +{r['offset']:#x} type {r['type']} {r['role']} "
                  f"{r['compiled_destination']:#x} -> {r['target_destination']:#x}")
    check_chain(build, node, rows)
    return dict(packet=HERE.name, target_sha256=SHA, records=list(rows.values()),
                bodies_sha256=sha(blob)), bytes(blob)


def controls(rows, blob, node):
    count = swaps = 0
    for row in rows:
        a, off = row['start'], row['source_offset']
        pair = [blob[off:off+row['bytes']], node.body(a)]
        for side, base in enumerate(pair):
            def reject(changed):
                try:
                    validate(row, pair[0] if side else changed, changed if side else pair[1])
                except ValueError:
                    return
                raise ValueError(f'accepted mutation at {a:#x}')

            for i in range(len(base)):
                changed = bytearray(base)
                changed[i] ^= 1
                reject(changed)
                count += 1
            va = a if side else row['compiled_va']
            label = 'target_destination' if side else 'compiled_destination'
            for r in row['relocations']:
                other = next(f[label] for candidate in rows for f in candidate['relocations']
                             if f['type'] == r['type'] and f[label] != r[label])
                pos = r['offset']
                changed = bytearray(base)
                changed[pos:pos+4] = (other-va-pos-4).to_bytes(4, 'little', signed=True)
                require(compare(base, changed, row['relocations'])['relocation_qualified'],
                        'swap outside mask')
                reject(changed)
                swaps += 1
    print(f'Rejected {count} byte mutations and {swaps} masked swaps across both images')


def rebuild(tmp):
    env = dict(os.environ, CARGO_HOME=str(tmp / 'home'), CARGO_TARGET_DIR=str(tmp / 'target'),
               CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUSTFLAGS=f'--remap-path-prefix={ROOT}=/repo')
    cmd = ['cargo', '+1.95.0', 'rustc', '--release', '--offline', '--locked', '--target',
           TRIPLE, '--', '-C', 'link-arg=-Wl,--emit-relocs']
    print(' '.join(cmd), flush=True)
    subprocess.run(cmd, check=True, env=env, cwd=HERE / 'probe')
    return (tmp / 'target' / TRIPLE / 'release/state_maps').read_bytes()


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    version = subprocess.check_output(['rustc', '+1.95.0', '-V'], text=True).strip()
    require(version == 'rustc 1.95.0 (59807616e 2026-04-14)', 'wrong rustc')
    node = Image(TARGET.read_bytes(), True)
    print(HERE.name, SHA, version)
    (ROOT / 'work').mkdir(exist_ok=True)
    print("CARGO_HOME and CARGO_TARGET_DIR fresh per build, --remap-path-prefix=<root>=/repo")
    for i in range(2):
        with tempfile.TemporaryDirectory(dir=ROOT / 'work') as folder:
            elf = rebuild(Path(folder))
        print(f'build {i+1} ELF SHA-256 {sha(elf)}')
        result = measure(elf, node)
        if i == 0:
            baseline = result
            elf_sha = sha(elf)
        else:
            require(sha(elf) == elf_sha, 'linked ELF drift')
            require(result == baseline, 'two-build mismatch')
    records, blob = result
    controls(records["records"], blob, node)
    for name, data in [('bodies.bin', blob), ('records.json', (json.dumps(records, indent=2, sort_keys=True)+'\n').encode())]:
        if args.write:
            (HERE / name).write_bytes(data)
        require((HERE / name).read_bytes() == data, f'{name} drift')
        print(name, sha(data))


if __name__ == '__main__':
    main()
