# SPDX-License-Identifier: MIT
"""Predict side_margin_l1's external fields from disjoint risk peers."""
import hashlib
import io
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

import capstone as cs
import elftools
from elftools.elf.elffile import ELFFile

sys.path.insert(0, 'tools')
from fde_extents import eh_frame_records

START, END = 0x4483920, 0x4483baa
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
CRATE = 'src/node115-risk-side-margin-swap'
MD = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
MD.detail = True


def check(condition, why):
    if not condition:
        raise ValueError(why)


def decode(data, start):
    ins = {i.address: i for i in MD.disasm(data, start)}
    check(sum(i.size for i in ins.values()) == len(data), 'decode')
    seen, todo = set(), [start]
    while todo:
        pc = todo.pop()
        if pc in seen:
            continue
        seen.add(pc)
        i = ins[pc]
        if i.group(cs.CS_GRP_JUMP):
            check(i.operands[0].type == cs.CS_OP_IMM, 'indirect branch')
            todo.append(i.operands[0].imm)
        if i.mnemonic not in ('jmp', 'ret', 'ud2') and pc+i.size < start+len(data):
            todo.append(pc+i.size)
    print(f'FDE {start:#x}..{start+len(data):#x} reachable={len(seen)}/{len(ins)}')
    return {pc: ins[pc] for pc in sorted(seen)}


def rip(i):
    m = i.operands[-1].mem
    check(m.base == cs.x86.X86_REG_RIP and not m.index, 'RIP operand')
    return i.address + i.size + m.disp


def location(path, data):
    length, line, col = struct.unpack('<QII', data[8:])
    check(len(path) == length, 'location length')
    if path.endswith(b'/src/map.rs'):
        check(b'/indexmap' in path, 'vendor path')
        path = b'indexmap/src/map.rs'
    return f'{path.decode()}:{line}:{col}'


def peers(image):
    elf = ELFFile(io.BytesIO(image))
    sections = [s for s in elf.iter_sections() if s['sh_addr'] and s['sh_type'] != 'SHT_NOBITS']

    def read(a, n):
        s, = [s for s in sections if s['sh_addr'] <= a and a+n <= s['sh_addr']+s['sh_size']]
        pos = a - s['sh_addr'] + s['sh_offset']
        return image[pos:pos+n]

    dyn = {a: v for a, kind, v in struct.iter_unpack('<QQq', elf.get_section_by_name('.rela.dyn').data())
           if kind == 8}
    fdes = {(r['start'], r['end']) for r in eh_frame_records(image)[1]}
    check((START, END) in fdes, 'caller FDE')
    bindings = {}

    def peer(a, b):
        check((a, b) in fdes and b <= START, 'peer FDE')
        return decode(read(a, b-a), a)

    def bind(name, ins, dest, size):
        check((dest, dest+size) in fdes, 'helper FDE')
        check(ins.mnemonic == 'call', 'peer call')
        if ins.operands[0].type == cs.CS_OP_IMM:
            address = ins.operands[0].imm
            check(address == dest, name)
        else:
            address = rip(ins)
            check(dyn[address] == dest, name)
        check(bindings.setdefault(name, address) == address, 'inconsistent slot')
        print(f'{ins.address:#x} {name} {address:#x} helper={dest:#x}/{size}')

    reserve = peer(0x447c3b0, 0x447c612)
    bind('reserved', reserve[0x447c453], 0x421a520, 347)
    resting = peer(0x4483860, 0x448391d)
    names = [('get', 0x47171f0, 205), ('hash', 0x47172c0, 371),
             ('get_index_of', 0x3ed2d10, 244), ('panic_bounds_check', 0x1680cbf, 61)]
    calls = [i for i in resting.values() if i.mnemonic == 'call']
    for i, (name, dest, size) in zip(calls, names, strict=True):
        bind(name, i, dest, size)
    aggregate = peer(0x4483500, 0x4483860)
    for pc in (0x4483778, 0x44837b4, 0x44837e5, 0x4483821):
        bind('quantity_alert', aggregate[pc], 0x4524e40, 369)
    for i in [aggregate[0x448376c], aggregate[0x44837d2], resting[0x448390d]]:
        check(i.mnemonic == 'lea', 'peer location')
        a = rip(i)
        record = read(a, 24)
        key = location(read(dyn[a], struct.unpack_from('<Q', record, 8)[0]), record)
        print(f'{i.address:#x} {key} {a:#x}')
        bindings[key] = a
    return bindings, read


def symbol(elf, rels, r):
    sym = elf.get_section(rels['sh_link']).get_symbol(r['r_info_sym'])
    sec = sym['st_shndx']
    return sym.name, elf.get_section(sec) if isinstance(sec, int) else None


def object_fields(blob):
    elf = ELFFile(io.BytesIO(blob))
    rels, = [s for s in elf.iter_sections() if s.name.startswith('.rela.text.') and '14swapped_margin' in s.name]
    body = elf.get_section(rels['sh_info']).data()
    fields = []
    for r in rels.iter_relocations():
        kind = r['r_info_type']
        name, sec = symbol(elf, rels, r)
        if kind == 2:
            pathrel = elf.get_section_by_name('.rela'+sec.name)
            ptr, = pathrel.iter_relocations()
            check((ptr['r_offset'], ptr['r_info_type']) == (0, 1), 'path relocation')
            path = symbol(elf, pathrel, ptr)[1].data()[ptr['r_addend']:].split(bytes(1), 1)[0]
            key = location(path, sec.data())
        elif kind == 4:
            key, = [k for k in ('get', 'hash', 'get_index_of') if f'{len(k)}{k}17h' in sec.name]
        else:
            check(kind == 9, 'unexpected relocation')
            key, = [k for k in ('reserved', 'quantity_alert', 'panic_bounds_check') if k in name]
            check(key == 'panic_bounds_check' or name.startswith('_ZN16side_margin_sink'), 'sink')
        fields.append((r['r_offset'], kind, key, r['r_addend']))
    return body, fields


def compare(body, fields, bindings, target, verbose=False):
    check(len(body) == len(target) == 650 and len(fields) == 12, 'extent')
    covered = set()
    for offset, kind, key, addend in fields:
        expected = struct.pack('<i', bindings[key]+addend-(START+offset))
        actual = target[offset:offset+4]
        check(actual == expected, 'placement '+key)
        covered.update(range(offset, offset+4))
        if verbose:
            print(f'+{offset:03x} type={kind} A={addend} {key} {body[offset:offset+4].hex()} => {expected.hex()}')
    diff = {i for i, (a, b) in enumerate(zip(body, target)) if a != b}
    check(len(covered) == 48 and diff <= covered and len(diff) == 42, 'raw differences')


def main():
    image = Path('artifacts/node/115/hl-node').read_bytes()
    check(hashlib.sha256(image).hexdigest() == SHA, 'digest')
    print('node115', SHA)
    print(subprocess.check_output(['rustc', '+1.95.0', '-V'], text=True).strip(),
          'capstone', cs.__version__, 'pyelftools', elftools.__version__)
    bindings, read = peers(image)
    with tempfile.TemporaryDirectory(dir='work') as tmp:
        cmd = 'cargo +1.95.0 rustc -q --release --offline --locked -j 2 -p side_margin_l1 -- --emit=obj'
        subprocess.run(cmd.split(), cwd=CRATE, check=True,
                       env=dict(os.environ, CARGO_TARGET_DIR=str(Path(tmp).resolve())))
        obj, = Path(tmp).glob('release/deps/side_margin_l1-*.o')
        blob = obj.read_bytes()
        body, fields = object_fields(blob)
    print('swapped_margin ET_REL hex', body.hex())
    target = read(START, END-START)
    compare(body, fields, bindings, target, True)
    cfg = decode(target, START)
    check(cfg[0x4483949].mnemonic == 'jne' and cfg[0x4483949].operands[0].imm == 0x4483b54
          and cfg[0x4483b54].op_str == 'eax, eax' and cfg[0x4483b54].mnemonic == 'xor', 'zero branch')
    for off, kind, key, _ in fields:
        i, = [i for i in cfg.values() if i.address+i.size == START+off+4]
        check(i.mnemonic == ('lea' if kind == 2 else 'call'), key)
    print('raw=608/650 nonfield=602/602 predicted=48/48 residual=0')
    # Corrupt only the RELA metadata in a private object copy.
    elf = ELFFile(io.BytesIO(blob))
    rel, = [s for s in elf.iter_sections() if s.name.startswith('.rela.text.') and '14swapped_margin' in s.name]
    bad = bytearray(blob)
    check(fields[0][2] == 'reserved', 'first field')
    bad[rel['sh_offset']+16] ^= 1
    try:
        compare(*object_fields(bytes(bad)), bindings, target)
    except ValueError as err:
        check(str(err) == 'placement reserved', 'wrong rejection')
        print('rejected corrupted reserved ELF addend')
    else:
        raise ValueError('accepted corrupt ELF')
    for key, wrong in [('reserved', 'quantity_alert'), ('l1/src/qtys/impl_sz.rs:9:1', 'l1/src/qtys/impl_ntl.rs:26:1')]:
        corrupt = dict(bindings)
        corrupt[key] = bindings[wrong]
        try:
            compare(body, fields, corrupt, target)
        except ValueError as err:
            check(str(err) == 'placement '+key, 'wrong rejection')
            print('rejected', key, 'bound to', wrong)
        else:
            raise ValueError('accepted corrupt binding')


if __name__ == '__main__':
    main()
