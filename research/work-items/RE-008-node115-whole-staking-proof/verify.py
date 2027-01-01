"""Offline #115 compiler comparison and caller checks. Run at checkout root."""
import csv
import hashlib
import json
from pathlib import Path
import re
import struct
import subprocess
import tempfile

import capstone as cs
import elftools
from elftools.elf.elffile import ELFFile

def _strict_object_pairs_262_2234(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError("duplicate JSON key: %r" % (key,))
        obj[key] = value
    return obj



HERE = Path(__file__).resolve().parent
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
TARGET = Path('artifacts/node/115/hl-node')
RUST = ['rustc', '+1.95.0']
FLAGS = '--edition=2021 --crate-type=lib -Copt-level=3 -Ccodegen-units=1 -Coverflow-checks=yes --emit=obj'.split()
BODIES = {'retired': (0x3c392f0, 303, 9), 'balance': (0x3c38c90, 346, 9),
          'pair': (0x4226090, 276, 8)}
CALLS = {'map': 0x3d4f6d0, 'array': 0x3d50270, 'string': 0x41c6110,
         'uint': 0x3d517e0, 'time': 0x41a0380}
KEYS = {b'validator': 0x7bbe92, b'last_epoch_round': 0x454310,
        b'b': 0x7b9b3b, b'l': 0x7b9af7, b'Time': 0x459f78,
        b'e': 0x7c8770, b't': 0x7c842e}
GOT = 0x64e4d08
HEX = 0x2eabb50
# ELF VAs, each site is checked on a path from the preceding FDE entry.
PATHS = [
    (0x3d30d90, 0x3d31172, 0x3d32c00, 0x3d32d0d, 0x412c6c0, 0x412ca42, 0x3c392f0),
    (0x3d30d90, 0x3d3122c, 0x3d2eab0, 0x3d2ebc9, 0x418fb70, 0x418fef2, 0x3c38c90),
    (0x420b5f0, 0x420b6d0, 0x42261b0, 0x42263a3, 0x4169680, 0x4169a38, 0x4226090),
]
FIELDS = [(0x3d32c00, 0x3d32c1e, 0x3d32c36, b'retired_signers'),
          (0x3d2eab0, 0x3d2eace, 0x3d2eae6, b'user_states'),
          (0x42261b0, 0x42262b1, 0x42262c0, b'validator_to_stake')]


def check(ok, detail):
    if not ok:
        raise ValueError(detail)


def extent(a):
    row = index[a]
    p = int(row['fde_va'], 16)
    length, back, delta, size = struct.unpack('<IIiI', read(p, 16))
    cie = p + 4 - back
    check(cie == int(row['cie_va'], 16) and length >= 13, 'bad FDE')
    # These two #115 CIEs use DW_EH_PE_pcrel | DW_EH_PE_sdata4.
    off = {0xca6ed8: 16, 0x103d604: 24}[cie]
    check(read(cie + off, 1) == b'\x1b' and p + 8 + delta == a
          and a + size == int(row['end_va'], 16), hex(a))
    return size


def flow(a):
    data = read(a, extent(a))
    ins = {i.address: i for i in md.disasm(data, a)}
    check(sum(i.size for i in ins.values()) == len(data), 'decode')
    todo, seen = [a], {}
    while todo:
        pc = todo.pop()
        if pc in seen:
            continue
        i = seen[pc] = ins[pc]
        if i.group(cs.CS_GRP_JUMP):
            if i.operands[0].type == cs.CS_OP_IMM:
                dest = i.operands[0].imm
                if a <= dest < a + len(data):
                    todo.append(dest)
            if i.mnemonic == 'jmp':
                continue
        if i.mnemonic not in ('ret', 'ud2', 'int3') and pc+i.size < a+len(data):
            todo.append(pc+i.size)
    return seen


def direct(i, dest):
    check(i.bytes[0] == 0xe8 and i.mnemonic == 'call'
          and i.operands[0].imm == dest, hex(i.address))


def callers():
    graphs = {a: flow(a) for path in PATHS for a in path[::2]}
    for path in PATHS:
        for a, site, dest in zip(path[::2], path[1::2], path[2::2]):
            direct(graphs[a][site], dest)
        print('entry/site/entry', ' '.join(map(hex, path)))
    for a, site, call, key in FIELDS:
        g = graphs[a]
        i = g[site]
        check(i.mnemonic == 'lea' and i.operands[1].mem.base == cs.x86.X86_REG_RIP, 'lea')
        va = site + i.size + i.disp
        check(read(va, len(key)) == key and g[site+i.size].op_str == f'edx, {len(key):#x}', key)
        direct(g[call], CALLS['string'])
        print(hex(site), hex(va), key.decode(), 'write_str', hex(call))
    return graphs


def compare(name, obj, target, verbose=True):
    a, size, count = BODIES[name]
    body = bytearray(obj.get_section_by_name('.text.' + name).data())
    check(len(body) == size == extent(a), 'extent')
    rel = obj.get_section_by_name('.rela.text.' + name)
    syms = obj.get_section(rel['sh_link'])
    check(rel.num_relocations() == count, 'count')
    covered = set()
    for r in rel.iter_relocations():
        pos, kind = r['r_offset'], r['r_info_type']
        sym = syms.get_symbol(r['r_info_sym'])
        check(r['r_addend'] == -4 and body[pos:pos+4] == bytes(4)
              and not covered.intersection(range(pos, pos+4)), 'slot')
        covered.update(range(pos, pos+4))
        if kind == 4:  # PLT32, local call
            section = obj.get_section(sym['st_shndx']).name
            label = re.fullmatch(r'\.text\._ZN5probe\d+(\w+?)17h[0-9a-f]+E', section)[1]
            dest = CALLS[label]
            direct(graphs[a][a+pos-1], dest)
        elif kind == 2:  # PC32, literal
            key = obj.get_section(sym['st_shndx']).data()
            label, dest = key.decode(), KEYS[key]
            check(read(dest, len(key)) == key, 'literal')
            i = graphs[a][a+pos-3]
            check(i.mnemonic == 'lea' and i.address+i.size+i.disp == dest, 'key binding')
        else:
            check(kind == 9 and sym.name == 'hex', 'GOTPCREL')
            label, dest = 'hex', GOT
            i = graphs[a][a+pos-2]
            check(i.mnemonic == 'call' and i.address+i.size+i.disp == GOT, 'hex binding')
        check(sym['st_value'] == 0, 'symbol offset')
        struct.pack_into('<i', body, pos, dest + r['r_addend'] - (a+pos))
        if verbose:
            print(f'  +{pos:03x} type={kind} {label} -> {dest:#x}')
    check(body == target, 'placed mismatch')
    if verbose:
        print(name, hex(a), 'unmasked', size-len(covered), 'placed', size,
              'diff=0 sha256', hashlib.sha256(body).hexdigest())


def reconcile():
    with (HERE.parent/'RE-008-node115-staking-mapped-inventory/inventory.tsv').open() as f:
        inv = {(int(r['start_va'], 16), int(r['end_va'], 16))
               for r in csv.DictReader(f, delimiter='\t')}
    with open('research/catalogue/byte-coverage.json') as f:
        windows = json.load(f, object_pairs_hook=_strict_object_pairs_262_2234)['windows']
    allw = {(w['start'], w['end']) for w in windows}
    staking = {(w['start'], w['end']) for w in windows if w['component'] == 'staking'}
    print('mapped', len(inv), 'staking exact', len(inv & staking),
          'other only', len((inv & allw)-staking), 'no exact', len(inv-allw),
          'staking outside', len(staking-inv))
    for a, n, _ in BODIES.values():
        check((a, a+n) in inv, 'inventory')
        overlap = [w['id'] for w in windows if w['start'] < a+n and w['end'] > a]
        print(hex(a), 'catalogue overlaps', overlap)
    for a in sorted(set(graphs) | set(CALLS.values()) | {HEX}):
        n = extent(a)
        print(hex(a), n, 'mapped' if (a, a+n) in inv else 'outside',
              ','.join(w['id'] for w in windows if (w['start'], w['end']) == (a, a+n)) or '-')


if __name__ == '__main__':
    data = TARGET.read_bytes()
    check(hashlib.sha256(data).hexdigest() == SHA, 'digest')
    print('RE-008 #3928 node115', SHA, 'capstone', cs.__version__, 'pyelftools', elftools.__version__)
    with open('work/index/node-115-fde.tsv') as f:
        index = {int(r['start_va'], 16): r for r in csv.DictReader(f, delimiter='\t')}
    md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
    md.detail = True
    with TARGET.open('rb') as f:
        elf = ELFFile(f)

        def read(a, n):
            p, = elf.address_offsets(a, n)
            return data[p:p+n]

        got = [(r['r_info_type'], r['r_addend']) for r in
               elf.get_section_by_name('.rela.dyn').iter_relocations() if r['r_offset'] == GOT]
        check(got == [(8, HEX)], 'relative relocation')
        print(hex(GOT), 'RELATIVE', hex(HEX))
        graphs = callers()
        reconcile()
        print(subprocess.check_output(RUST+['--version'], text=True).strip(), *FLAGS)
        with tempfile.TemporaryDirectory(dir='work') as tmp:
            out = Path(tmp)/'probe.o'
            subprocess.run(RUST+FLAGS+[str(HERE/'probe.rs'), '-o', str(out)], check=True)
            with out.open('rb') as stream:
                obj = ELFFile(stream)
                for name, (a, n, _) in BODIES.items():
                    compare(name, obj, read(a, n))
                for offset in [0, 0x30]:
                    bad = bytearray(read(0x3c392f0, 303))
                    bad[offset] ^= 1
                    try:
                        compare('retired', obj, bad, False)
                    except ValueError as err:
                        check(str(err) == 'placed mismatch', err)
                        print(f'rejected retired +{offset:#x} xor 1: {err}')
                    else:
                        raise ValueError('corrupt body accepted')
