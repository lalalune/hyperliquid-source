#!/usr/bin/env python3
"""Post-comparison validation of archive error and input forms, without executing the node."""
from argparse import ArgumentParser
from functools import cache
from pathlib import Path
from struct import iter_unpack, unpack_from
import sys

import capstone as cs
HERE = Path(__file__).resolve().parent
ap = ArgumentParser(description=__doc__, allow_abbrev=False)
ap.add_argument('--root', type=Path, default=HERE.parents[2])
args = ap.parse_args()
root = args.root.resolve()
sys.path.insert(0, str(root/'tools'))
from inputs import NODE, ENUM, SYSTEM, RECEIPT, MAP, sha
from predict import PARENT
from unwind_compare_115 import load_target, SHA256, require

require(SHA256 == NODE, 'node identity')
print('Post-link observations only', NODE)
t = load_target()
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True
s = t.secs['.rela.dyn']
rel = {loc: value for loc, kind, value in
       iter_unpack('<QQq', t.data[s['offset']:s['offset']+s['size']]) if kind == 8}
IDENT, NUM = 0x18c10c0, 0x340a0e0


@cache
def instructions(a):
    n = t.fdes[a]['end'] - a
    b = t.body(a, n)
    items = {i.address-a: i for i in md.disasm(b, a)}
    require(sum(i.size for i in items.values()) == n, 'FDE linear decode')
    print('FDE', hex(a), n, sha(b))
    return items


def check(a, k, text):
    i = instructions(a)[k]
    actual = f'{i.mnemonic} {i.op_str}'.strip()
    require(text == actual, f'{a:x}+{k} {actual}')
    print(hex(i.address), i.bytes.hex(), actual)
    return i


def rip(a, k, target):
    i = instructions(a)[k]
    mem, = [o.mem for o in i.operands if o.type == cs.CS_OP_MEM and o.mem.base == cs.x86.X86_REG_RIP]
    require(i.address+i.size+mem.disp == target, 'RIP reference')
    print(hex(i.address), i.bytes.hex(), i.mnemonic, 'RIP', hex(target))


def literal(p, text):
    i = t._offset('.rodata', p)
    require(t.data[i:i+len(text)] == text, 'literal')
    print('literal', hex(p), repr(text))


def table(a, p, markers, bias, targets):
    for marker, offset in zip(markers, targets, strict=True):
        dest = p + unpack_from('<i', t.data, t._offset('.rodata', p + 4*(marker-bias)))[0]
        require(dest == a+offset and offset in instructions(a), 'switch arm')
        print('dispatch', hex(p), hex(marker), hex(dest))


# Reth115 requires a single pair for the payload. The name reader also
# runs on unit syntax, where a valid identifier then reaches invalid_type.
for k, text in [(99, 'cmp eax, 1'), (102, 'je 0x17b83c7'), (104, 'jmp 0x17b8550'),
                (222, 'cmp eax, 1'), (225, 'jne 0x17b8550'), (243, 'mov edx, 1'),
                (248, 'call 0x18c10c0'), (258, 'cmp al, 9'), (260, 'jne 0x17b841a'),
                (272, 'call 0x18eabc0'), (476, 'call 0x18c10c0'), (486, 'cmp al, 9'),
                (488, 'jne 0x17b8502'), (495, 'call 0x18bf580'), (615, 'cmp eax, 1'),
                (618, 'je 0x17b83c7'), (624, 'mov byte ptr [rbx + 8], 4')]:
    check(ENUM, k, text)
rip(0x18bf580, 13, 0x641f9a0)
literal(rel[0x641f9a0], b'newtype variant')
check(0x18bf580, 97, 'call 0x18be120')
for k, addr in [(1045, 0x22dc350), (1183, 0x22dc350), (1217, 0x22dc420)]:
    check(IDENT, k, f'call {hex(addr)}')
check(0x22dc350, 12, 'cmp rdx, 7')
for j, byte in enumerate(b'Reth115'):
    k = 18 if not j else 17 + 6*j
    byte_at = 'rsi' if not j else f'rsi + {j}'
    i = check(0x22dc350, k, f'cmp byte ptr [{byte_at}], {hex(byte)}')
    check(0x22dc350, k+i.size, 'jne 0x22dc398')
for k, text in [(0, 'cmp rdx, 7'), (4, 'jne 0x22dc440'), (6, 'mov eax, 0x68746552'),
                (11, 'xor eax, dword ptr [rsi]'), (13, 'mov ecx, 0x35313168'),
                (18, 'xor ecx, dword ptr [rsi + 3]'), (21, 'or ecx, eax'),
                (23, 'jne 0x22dc440'), (25, 'mov byte ptr [rdi], 9')]:
    check(0x22dc420, k, text)

# FixPos goes through marker zero and its byte argument. All explicit integer
# markers use the numeric callback. Unsigned zero reaches success tag 9.
check(IDENT, 62, 'xor r9d, r9d')
check(IDENT, 65, 'jmp 0x18c1158')
rip(IDENT, 129, 0x4b7e18)
table(IDENT, 0x4b7e18, range(0xcc, 0xd4), 0, [146]*8)
rip(IDENT, 162, 0x64e28c0)
require(rel[0x64e28c0] == NUM, 'numeric identifier callback')
rip(NUM, 21, 0x776e48)
table(NUM, 0x776e48, range(0xcc, 0xd4), 0xc0, [382, 352, 256, 135, 308, 488, 435, 544])
for k, text in [(9, 'lea eax, [r8 - 0xc0]'), (16, 'cmp eax, 0x20'), (19, 'ja 0x340a140'),
                (96, 'test r8d, r8d'), (99, 'jne 0x340a155'), (101, 'test cl, cl'),
                (103, 'je 0x340a350'), (172, 'test rdx, rdx'), (175, 'je 0x340a350'),
                (288, 'test edx, edx'), (290, 'je 0x340a350'), (416, 'test rcx, rcx'),
                (419, 'je 0x340a350'), (619, 'test dx, dx'), (622, 'jne 0x340a3c5'),
                (624, 'mov byte ptr [rdi], 9'), (841, 'call 0x3046740')]:
    check(NUM, k, text)
rip(NUM, 758, 0x648a468)
literal(rel[0x648a468], b'variant index 0 <= i < 1')
rip(NUM, 826, 0x446a6b)
literal(0x446a6b, b'\x0finvalid value: \xc0\x0b, expected \xc0\0')

# Signed markers pass through error formatters even at zero.
check(NUM, 347, 'jmp 0x340a38d')
for k, child, p, call in [(685, 0x43f5f40, 32, 100), (530, 0x4407c30, 32, 100),
                           (474, 0x440dcf0, 31, 99), (727, 0x4410d70, 28, 96)]:
    check(NUM, k, f'call {hex(child)}')
    rip(child, p, 0x6489080)
    rip(child, call-12, 0x44f07a)
    check(child, call, 'call 0x3046740')
literal(0x44f07a, b'\x0einvalid type: \xc0\x0b, expected \xc0\0')
require(rel[0x6489080+24] == 0x44dc1b0, 'signed Expected callback')
rip(0x44dc1b0, 11, 0x4814a7)
check(0x44dc1b0, 18, 'mov edx, 0x12')
literal(0x4814a7, b'variant identifier')

# Mode on the binary sequence path. The two vectors use zero, while each
# level of the map propagates the readable flag from the deserializer.
for k, dest in [(2289, SYSTEM), (2783, RECEIPT), (5676, RECEIPT), (7998, SYSTEM)]:
    check(PARENT, k, 'xor edx, edx')
    check(PARENT, k+2, 'call '+hex(dest))
for k, call in [(2480, 2488), (5832, 5848)]:
    check(PARENT, k, 'movzx edx, byte ptr [r14 + 0x24]')
    check(PARENT, call, 'call '+hex(MAP))
check(0x2799980, 276, 'movzx edx, byte ptr [r15 + 0x24]')
check(0x2799980, 289, 'call 0x1bca080')
for a, k, byte, handler in [(SYSTEM, 1167, 1620, 0x267fd40), (RECEIPT, 1167, 1620, 0x26831d0),
                            (MAP, 1237, 1831, 0x27d3ce0), (0x1bca080, 1237, 1831, 0x2813940)]:
    check(a, k, 'test dl, dl')
    check(a, k+2, 'jne '+hex(a+byte))
    check(a, k+35, 'call '+hex(handler))
print('PASS unsigned and signed tag paths, named and binary identifier paths, collection mode')
