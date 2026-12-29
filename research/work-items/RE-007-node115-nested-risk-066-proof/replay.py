"""Offline prediction of rank RELA fields using disjoint #115 witnesses."""
import hashlib
import os
import re
from pathlib import Path
import struct
import subprocess
import sys

import capstone as cs
from capstone.x86 import X86_OP_IMM, X86_OP_MEM, X86_REG_RIP

here = Path(__file__).resolve().parent
sys.path.insert(0, str(here.parent / 'RE-007-node115-position-rank'))
import verify as rank  # reuse only the MIT build/extraction and ELF readers

BASE = 0x446b840
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
os.environ['CARGO_BUILD_JOBS'] = '2'
version = subprocess.check_output(['rustc', '+1.95.0', '-Vv'], text=True)
assert 'host: x86_64-unknown-linux-gnu' in version and 'rustc 1.95.0 ' in version
print(version.splitlines()[0], 'capstone', cs.__version__)
if not __debug__:
    raise RuntimeError('run without -O')
code, rela = rank.build("work/066build")['rank']
assert code == bytes.fromhex((here.parent / 'RE-007-node115-position-rank/source.hex').read_text(encoding="utf-8"))
print('rank.o text', code.hex())
image = Path(rank.NODE).read_bytes()
assert hashlib.sha256(image).hexdigest() == SHA
print('node115', SHA)
sections = {s['name']: s for s in rank.sections(image)}
frames = {r['start']: r['end'] for r in rank.eh_frame_records(image)[1]}
dyn = {p: v for p, k, v in rank.relocations(rank.section(image, sections['.rela.dyn'])) if k == 8}
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True


def read(name, va, size):
    sec = sections[name]
    off = va - sec['address']
    assert 0 <= off <= sec['size'] - size
    return image[sec['offset'] + off:sec['offset'] + off + size]


def body(start):
    size = frames[start] - start
    ins = {i.address: i for i in md.disasm(read('.text', start, size), start)}
    assert sum(i.size for i in ins.values()) == size
    print('FDE', hex(start), hex(frames[start]), len(ins))
    return ins


def ref(i):
    op = i.operands[-1]
    if op.type == X86_OP_IMM:
        assert i.mnemonic == 'call'
        return op.imm
    assert op.type == X86_OP_MEM and op.mem.base == X86_REG_RIP
    return i.address + i.size + op.mem.disp


def reachable(ins):
    todo, seen = [min(ins)], set()
    while todo:
        pc = todo.pop()
        if pc in seen:
            continue
        i = ins[pc]
        seen.add(pc)
        if i.group(cs.CS_GRP_JUMP) and i.operands[0].type == X86_OP_IMM:
            todo.append(i.operands[0].imm)
        if i.mnemonic not in ('ret', 'jmp', 'ud2', 'int3'):
            nxt = pc + i.size
            if nxt in ins:
                todo.append(nxt)
    return seen


# Use other complete FDEs only. Each tuple names the role, xref and source symbol fragment.
peers = {
    0x446bcd0: [('tree', 0x446bd23, '11search_tree17h'), ('deque', 0x446bd45, '6search17h')],
    0x446bdd0: [('summary', 0x446be39, '4risk7summary17h')],
    0x448b800: [('tiers', 0x448b89e, '4risk5tiers17h'),
                ('maintenance', 0x448b8aa, '5Tiers11maintenance17h'),
                ('product', 0x448b928, ''), ('none', 0x448b92f, '6option13unwrap_failed'),
                ('sat', 0x448b949, ''), ('event', 0x448b959, '4risk5event17h')],
    0x4472ea0: [('message', 0x4473275, ''), ('vtable', 0x447327c, ''),
                ('entry', 0x4473283, ''), ('error', 0x4473294, '6result13unwrap_failed')],
    0x4473440: [('oracle', 0x4473bfa, ''), ('bounds', 0x4473c01, '18panic_bounds_check')],
}
symbols, dest = {}, {}
for start, rows in peers.items():
    assert frames[start] <= BASE or start >= BASE + len(code)
    ins = body(start)
    for role, pc, symbol in rows:
        i = ins[pc]
        va = dest[role] = ref(i)
        callee = '-'
        if symbol:
            assert i.mnemonic == 'call'
            direct = i.operands[0].type == X86_OP_IMM
            target = va if direct else dyn[va]
            assert target in frames
            callee = hex(target)
            symbols[symbol] = (role, 4 if direct else 9)
        else:
            assert i.mnemonic == 'lea'
        print('peer', role, hex(pc), i.bytes.hex(), hex(va), callee)

for role, path, line, column in [
    ('product', 'clearinghouse/position.rs', 204, 57), ('sat', 'qtys/impl_ntl.rs', 70, 1),
    ('entry', 'qtys/mod.rs', 847, 1), ('oracle', 'clearinghouse/oracle/oracle.rs', 433, 18)
]:
    va = dest[role]
    n, l, c = struct.unpack('<QII', read('.data.rel.ro', va + 8, 16))
    assert (l, c) == (line, column)
    assert read('.rodata', dyn[va], n) == ('l1/src/' + path).encode()
    print('Location', role, path, l, c)
head = struct.pack('<QQQ', 0, 0, 1)
assert read('.data.rel.ro', dest['vtable'], 24) == head and dest['vtable'] not in dyn
method = dyn[dest['vtable'] + 24]
assert method in frames
print('vtable +24', hex(method))
ro = rank.section(image, sections['.rodata'])
locations = {(29, 1): 'sat', (92, 47): 'entry', (40, 14): 'product', (111, 27): 'oracle'}


def classify(label, kind):
    if isinstance(label, str):
        role, expected = next(v for s, v in symbols.items() if s in label)
        assert kind == expected
        return role
    assert kind == 2
    if label.startswith(head):
        return 'vtable'
    if label.startswith(bytes(8)):
        return locations[struct.unpack_from('<II', label, 16)]
    if label.startswith(b'called `Result::unwrap()'):
        assert read('.rodata', dest['message'], len(label)) == label
        return 'message'
    for role, value in [('floor', struct.pack('<d', 1e-8)),
                        ('unpack', struct.pack('<4I', 0x43300000, 0x45300000, 0, 0)),
                        ('bias', struct.pack('<2d', 2**52, 2**84))]:
        if label.startswith(value):
            assert ro.find(value) >= 0 and ro.find(value) == ro.rfind(value)
            dest[role] = sections['.rodata']['address'] + ro.index(value)
            return role
    raise ValueError(label)


# Compute predictions separately. Neither image nor compiler output is rewritten.
fields = {}
for off, kind, addend, label in rela:
    role = classify(label, kind)
    assert addend == -4 and code[off:off+4] == bytes(4)
    predicted = struct.pack('<i', dest[role] + addend - (BASE + off))
    fields[off] = predicted
    source = re.sub(r"17h[0-9a-f]{16}E$", "", label) if isinstance(label, str) else label.hex()
    print('RELA', hex(off), kind, addend, role, hex(dest[role]), predicted.hex(), source)
assert len(fields) == 25 and len(code) == frames[BASE] - BASE == 1008
target = read('.text', BASE, len(code))
covered = {p for o in fields for p in range(o, o+4)}
assert len(covered) == 100


def check(data):
    if len(data) != len(code):
        raise ValueError('extent')
    for off, prediction in fields.items():
        if data[off:off+4] != prediction:
            raise ValueError(hex(off))
    if any(x != y for p, (x, y) in enumerate(zip(data, code)) if p not in covered):
        raise ValueError('outside')


check(target)
diff = [p for p, (x, y) in enumerate(zip(target, code)) if x != y]
print('raw differing offsets', ' '.join(map(hex, diff)))
print('raw', len(code)-len(diff), 'outside', len(code)-len(covered), 'predicted', len(covered))
assert len(diff) == 98
for p in [*fields, 0]:
    bad = bytearray(target)
    bad[p] ^= 1
    try:
        check(bad)
    except ValueError as e:
        assert str(e) == (hex(p) if p else 'outside')
    else:
        raise AssertionError('accepted corruption')
print('rejected 25 single-field corruptions and entry opcode corruption')
ins = body(BASE)
assert 0x446ba32 in reachable(ins)
chain = [i for p, i in ins.items() if 0x446ba2a <= p < 0x446ba48]
assert [i.mnemonic for i in chain] == ['lea', 'mov', 'call', 'mov', 'mov', 'call', 'test']
assert [ref(i) for i in chain if i.mnemonic == 'call'] == [dest['tiers'], dest['maintenance']]
for i in chain:
    print(hex(i.address), i.mnemonic, i.op_str)
margin = dyn[dest['maintenance']]
assert margin == 0x38b54b0
consumer = body(margin)
assert ref(consumer[0x38b54dd]) == 0x3cd80d0 in frames
assert {0x38b54dd, 0x38b5592, 0x38b55a6, 0x38b55ca} <= reachable(consumer)
print('maintenance range 0x3cd80d0 row', consumer[0x38b5592].op_str, 'both div sites reachable')
