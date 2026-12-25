# SPDX-License-Identifier: MIT
"""Run from checkout root. Never execute any linked image."""
import csv
import hashlib
import os
from pathlib import Path
import struct
import subprocess as sp
from tempfile import TemporaryDirectory

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).parent
NODE = Path('artifacts/node/115/hl-node')
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
RUST = ['rustc', '+1.95.0']
COUNT = 14
if not __debug__:
    raise RuntimeError('assertions required')


def section(elf, name):
    s = elf.get_section_by_name(name)
    return s['sh_addr'], s.data()


def inputs(obj):
    with obj.open('rb') as f:
        e = ELFFile(f)
        bodies = []
        for name in ('9remaining', '9available'):
            s, = [s for s in e.iter_sections() if s.name.startswith('.text.') and name in s.name]
            assert s['sh_flags'] & 4
            assert not e.get_section_by_name('.rela' + s.name)
            bodies.append(s.data())
        assert list(map(len, bodies)) == [15, 18]
        return tuple(bodies)


def target_frames(text, base, bodies):
    # Use the local index as a candidate filter only.
    with open('work/index/node-115-fde.tsv') as f:
        for row in csv.DictReader(f, delimiter='\t'):
            n = int(row['size'])
            if n in (15, 18) and row['section'] == '.text':
                va = int(row['start_va'], 16)
                if text[va-base:va-base+n] in bodies:
                    assert int(row['end_va'], 16) == va+n and not row['lsda_va']
                    yield va, int(row['fde_va'], 16)


def compare(elf, bodies, node=False, damage=None):
    base, text = section(elf, '.text')
    data, tables = section(elf, '.data.rel.ro')
    eh, frames = section(elf, '.eh_frame')
    hdr, index = section(elf, '.eh_frame_hdr')
    assert index[:4] == bytes.fromhex('011b033b')
    assert len(index) == 12 + 8 * struct.unpack_from('<I', index, 8)[0]
    lookup = {hdr+x: hdr+y for x, y in struct.iter_unpack('<ii', index[12:])}
    candidates = dict(target_frames(text, base, bodies)) if node else lookup
    matched = [set(), set()]
    for va, addr in candidates.items():
        assert lookup[va] == addr
        size, back, delta, extent = struct.unpack_from('<IIiI', frames, addr-eh)
        cie = addr + 4 - back - eh
        # Only the simple zR CIE with signed four-byte PC-relative encoding.
        assert frames[cie+8:cie+17] == b'\x01zR\0\x01\x78\x10\x01\x1b'
        assert size >= 13 and addr+8+delta == va
        body = text[va-base:va-base+extent]
        if body in bodies:
            matched[bodies.index(body)].add(va)
        elif node:
            raise ValueError('target extent')
    rel = {slot: dest for slot, info, dest in
           struct.iter_unpack('<QQq', section(elf, '.rela.dyn')[1])
           if info == 8 and data <= slot < data + len(tables)}
    slots = sorted(s for s, v in rel.items() if v in matched[0])
    if damage == 'redirect':
        rel[slots[0]+16] = rel[slots[1]+16]
    rows = []
    for s in slots:
        if struct.unpack_from('<QQ', tables, s-data-16) != (24, 8):
            raise ValueError('receiver layout')
        if rel.get(s+16) not in matched[1]:
            raise ValueError('unpaired slot')
        rows.append((s, rel[s], rel[s+16]))
    if len(rows) != COUNT or any({r[i+1] for r in rows} != group
                                 for i, group in enumerate(matched)):
        raise ValueError('incomplete dispatch coverage')
    return rows, tuple(map(len, matched))


def run(tmp):
    assert hashlib.sha256(NODE.read_bytes()).hexdigest() == SHA
    print('node115', SHA)
    sysroot = sp.check_output(RUST + ['--print', 'sysroot'], text=True).strip()
    lld = Path(sysroot) / 'lib/rustlib/x86_64-unknown-linux-gnu/bin/rust-lld'
    print(sp.check_output(RUST + ['-V'], text=True).strip())
    print(sp.check_output([lld, '-flavor', 'gnu', '--version'], text=True).strip())
    objects = []
    for i in range(COUNT):
        obj = tmp / f'unit{i}.o'
        sp.run(RUST + ['--crate-name', f'unit{i}', '--crate-type', 'lib', '--emit=obj',
                       '-Copt-level=3', '-Coverflow-checks=yes', '-Cforce-unwind-tables=yes',
                       HERE / 'probe.rs', '-o', obj], env=dict(os.environ, ROOT=f'view{i}'),
               check=True)
        objects.append(obj)
    bodies, = {inputs(o) for o in objects}
    print('objects', len(objects), 'remaining available', *(b.hex() for b in bodies))
    with NODE.open('rb') as f:
        node = ELFFile(f)
        rows, expected = compare(node, bodies, node=True)
        assert expected == (COUNT, COUNT)
        print('target slot+24 remaining_FDE available_FDE_at_slot+40')
        for row in rows:
            print(*(hex(x) for x in row))
        for fault in ('opcode', 'redirect'):
            bad = bodies
            if fault == 'opcode':
                b = bodies[0]
                bad = (b[:11] + bytes([b[11] ^ 1]) + b[12:], bodies[1])
            try:
                compare(node, bad, node=True, damage=fault)
            except ValueError as exc:
                assert str(exc) == 'incomplete dispatch coverage'
                print('rejected', fault, exc)
            else:
                raise AssertionError(fault)
    for mode in ('default', 'none', 'safe', 'all'):
        out = tmp / 'probe'
        flags = [] if mode == 'default' else ['--icf=' + mode]
        sp.run([lld, '-flavor', 'gnu', '-pie', '--gc-sections', '--eh-frame-hdr',
                '--entry=view0', *[f'--undefined=view{i}' for i in range(1, COUNT)],
                *flags, *objects, '-o', out], check=True)
        with out.open('rb') as f:
            rows, counts = compare(ELFFile(f), bodies)
        print(mode, 'tables', len(rows), 'distinct', *counts, 'matches', counts == expected,
              'sha256', hashlib.sha256(out.read_bytes()).hexdigest())
        print('destinations', ' '.join(f'{a:x}/{b:x}' for _, a, b in rows))
        assert counts == ((1, 1) if mode == 'all' else expected)


with TemporaryDirectory(dir='work') as directory:
    run(Path(directory))
