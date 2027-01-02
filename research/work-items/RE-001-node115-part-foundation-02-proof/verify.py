"""Static #115 array prefix proof. Only the independently built probe runs."""
from collections import Counter
from hashlib import sha256
from pathlib import Path
import struct
import subprocess

import capstone as cs
import elftools
from elftools.elf.elffile import ELFFile

packet = Path(__file__).resolve().parent
crate = Path('src/node115-nonce-ring')
work = Path('work/f02')
work.mkdir(exist_ok=True, parents=True)
digest = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
target = Path('artifacts/node/115/hl-node')
if not (sha256(target.read_bytes()).hexdigest() == digest):
    raise AssertionError()
print('RE-001 #3906 #115', digest, 'capstone', cs.__version__, 'elftools', elftools.__version__)
elf = ELFFile(target.open('rb'))
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True


def read(va, size):
    elf.stream.seek(next(elf.address_offsets(va, size)))
    data = elf.stream.read(size)
    if not (len(data) == size):
        raise AssertionError()
    return data


def body(fde, start, end):
    # .eh_frame pcrel sdata4 initial_location, followed by range
    length, cie, delta, size = struct.unpack('<IIiI', read(fde, 16))
    if not (fde + 4 - cie == 0x103d604 and length >= 12):
        raise AssertionError()
    if not (fde + 8 + delta == start and start + size == end):
        raise AssertionError()
    data = read(start, size)
    print(f'FDE {fde:x} {start:x}..{end:x}', sha256(data).hexdigest())
    return data


def decode(data, start):
    code = {i.address: i for i in md.disasm(data, start)}
    if not (sum(i.size for i in code.values()) == len(data)):
        raise AssertionError()
    return code


def rip(i):
    return i.address + i.size + i.operands[-1].mem.disp


caller = decode(body(0x11596c8, 0x2923c30, 0x2923d91), 0x2923c30)
base = 0x17ca720
reader = body(0x10854f8, base, 0x17cb54b)
if not (caller[0x2923c4d].mnemonic == 'call' and caller[0x2923c4d].operands[0].imm == base):
    raise AssertionError()
if not (read(rip(caller[0x2923c3c]), caller[0x2923c48].operands[1].imm) == b'NonceSetDe'):
    raise AssertionError()
for va in (0x2923c3c, 0x2923c43, 0x2923c48, 0x2923c4d, 0x2923c52, 0x2923c57):
    print(hex(va), caller[va].mnemonic, caller[va].op_str)


def extract(data):
    code = decode(data, base)

    def at(low):
        return code[0x17c0000 + low]

    # Conditional edges, including short-count convergence and depth split.
    for src, op, dst in [
        (0xa758, 'je', 0xa79a), (0xa76b, 'jne', 0xa853),
        (0xa778, 'je', 0xa7df), (0xa791, 'js', 0xa7e9),
        (0xa7e4, 'jmp', 0xac33), (0xa7ee, 'ja', 0xa86a),
        (0xa7f2, 'jae', 0xa818), (0xa81a, 'jae', 0xa846),
        (0xa820, 'jmp', 0xa93b), (0xa84d, 'jb', 0xab50),
        (0xab64, 'jb', 0xac1f), (0xab7e, 'jmp', 0xa93e),
        (0xabec, 'jb', 0xac1f), (0xac08, 'jmp', 0xa93e),
        (0xac3f, 'jmp', 0xaeb9), (0xa946, 'je', 0xb497),
        (0xa954, 'je', 0xaeb4), (0xa96c, 'je', 0xad19),
    ]:
        i = at(src)
        if (i.mnemonic, i.operands[0].imm) != (op, at(dst).address):
            raise ValueError(f'edge {i.address:x}: {i.mnemonic} {i.op_str}')
    table = rip(at(0xa856))
    widths = {}
    for marker, dest, cmp_va in [(0xdc, 0xabe0, 0xabe8), (0xdd, 0xab58, 0xab60)]:
        offset, = struct.unpack('<i', read(table + marker * 4, 4))
        if not (table + offset == at(dest).address):
            raise AssertionError()
        widths[marker] = at(cmp_va).operands[1].imm
        print(f'table {table:x}[{marker:x}] -> {table+offset:x} width {widths[marker]}')
    if not (at(0xab74).mnemonic == 'bswap' and at(0xabf5).op_str == 'dx, 8'):
        raise AssertionError()
    if not (at(0xac1f).op_str == 'rax, rcx' and at(0xac26).operands[1].imm == 0):
        raise AssertionError()
    if not (at(0xa94c).op_str == 'ax' and at(0xa94f).op_str == 'word ptr [r14 + 0x22], ax'):
        raise AssertionError()
    if not (at(0xa966).mnemonic == 'cmovb' and rip(at(0xb49e)) == 0x64df848):
        raise AssertionError()
    tags = [at(x).operands[1].imm for x in (0xa7df, 0xac2e, 0xaeb4)]
    if not (at(0xaeb9).operands[1].imm == 1):
        raise AssertionError()
    if not (at(0xaec1).op_str == "rax, qword ptr [rsp]"):
        raise AssertionError()
    if not (at(0xaed7).op_str == "ecx, byte ptr [rsp + 8]"):
        raise AssertionError()
    if not (at(0xaedc).op_str == "byte ptr [rbx + 8], cl"):
        raise AssertionError()
    if not (at(0xaf12).op_str == "qword ptr [rbx], rax"):
        raise AssertionError()
    for lo, hi in [(0xa731, 0xa795), (0xa7df, 0xa7f2), (0xa818, 0xa820),
                   (0xa846, 0xa864), (0xa93b, 0xa97d), (0xab58, 0xab7e),
                   (0xabe0, 0xac08), (0xac1f, 0xac3f), (0xaeb4, 0xaedc),
                   (0xaf12, 0xaf15), (0xb497, 0xb49e)]:
        for va, ins in code.items():
            if at(lo).address <= va <= at(hi).address:
                print(f'{va:x} {ins.bytes.hex()} {ins.mnemonic} {ins.op_str}')
    return (range(at(0xa7f0).operands[1].imm, at(0xa818).operands[1].imm),
            widths, tags, at(0xa960).operands[1].imm, at(0xa972).operands[1].mem.scale)


fixed, widths, tags, cap, stride = extract(reader)
bad = bytearray(reader)
bad[0x17cabec - base] ^= 1  # JB -> JAE on the array16 remaining-byte test
try:
    extract(bytes(bad))
except ValueError as error:
    print('rejected mutated reader:', error)
else:
    raise AssertionError('accepted reversed short-count branch')

# Generate from known counts, independently encode their wire representations.
cases = []
expected = []
for depth in [0, 1, 2, 65535]:
    def record(data, remaining, after, outcome):
        cases.append(f'{depth} {data.hex()}')
        expected.append(f'{remaining} {after} {outcome}')

    record(b'', 0, depth, f'error {tags[0]}')
    headers = [(bytes([m]), m - fixed.start) for m in fixed]
    for marker, width in widths.items():
        prefix = bytes([marker])
        for n in range(width):
            record(prefix + b'\xab' * n, 0, depth, f'error {tags[1]}')
        for count in [0, 1, 0x1234, 65535, 65536, cap-1, cap, cap+1, 0x80000000, 0xffffffff]:
            if count < (1 << (width * 8)):
                headers.append((prefix + count.to_bytes(width, 'big'), count))
    for header, count in headers:
        outcome = ('zero' if depth == 0 else f'error {tags[2]}' if depth == 1
                   else f'enter {count} {min(cap, count) * stride}')
        for tail in [b'', b'\xab\xcd']:
            record(header + tail, len(tail), max(depth-1, 0), outcome)

rustc = ['rustc', '+1.95.0', '--edition=2024', '-Copt-level=2', '-Cpanic=abort']
lib = work / 'libnode115_nonce_ring.rlib'
probe = work / 'probe'
subprocess.run([*rustc, '--crate-type=rlib', '--crate-name=node115_nonce_ring',
                crate / 'src/lib.rs', '-o', lib], check=True)
subprocess.run([*rustc, packet / 'probe.rs', '--extern', f'node115_nonce_ring={lib}',
                '-o', probe], check=True)
actual = subprocess.check_output([probe], text=True, input='\n'.join(cases)+'\n').splitlines()
for case, result, want in zip(cases, actual, expected, strict=True):
    if not (result == want):
        raise AssertionError((case, result, want))
print('rustc 1.95.0', len(actual), 'matches', Counter(x.split()[2] for x in actual))
for example in ['2 ', '0 ddababab', '1 dcab', '0 90abcd', '1 90abcd', '2 dd00020001abcd']:
    print(repr(example), '->', actual[cases.index(example)])
