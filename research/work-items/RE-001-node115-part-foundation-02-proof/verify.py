"""Static #115 array prefix proof. Only the independently built probe runs."""
from collections import Counter
from hashlib import sha256
from pathlib import Path
import struct
import subprocess

import capstone as cs
import elftools
from elftools.elf.elffile import ELFFile

EXPECTED_OFFLINE_TXT_EXACT = ['RE-001 #3906 #115 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301 capstone 5.0.7 elftools 0.32', 'FDE 11596c8 2923c30..2923d91 8afdb14996738fad76d2015b740adca081cec3ca61e6436df3c2a698280678fe', 'FDE 10854f8 17ca720..17cb54b 5be1129265989da40108af0fcafc5abed0c787c883bb42c526cf302b6a708011', '0x2923c3c lea rdx, [rip - 0x2323ed0]', '0x2923c43 lea rdi, [rsp + 8]', '0x2923c48 mov ecx, 0xa', '0x2923c4d call 0x17ca720', '0x2923c52 cmp dword ptr [rsp + 8], 1', '0x2923c57 jne 0x2923c77', 'table 49f898[dc] -> 17cabe0 width 2', 'table 49f898[dd] -> 17cab58 width 4', '17ca731 4989f6 mov r14, rsi', '17ca734 4889fb mov rbx, rdi', '17ca737 4883f90a cmp rcx, 0xa', '17ca73b 751d jne 0x17ca75a', '17ca73d 48b85f45787453747275 movabs rax, 0x757274537478455f', '17ca747 483302 xor rax, qword ptr [rdx]', '17ca74a 0fb74a08 movzx ecx, word ptr [rdx + 8]', '17ca74e 4881f163740000 xor rcx, 0x7463', '17ca755 4809c1 or rcx, rax', '17ca758 7440 je 0x17ca79a', '17ca75a 410fb64620 movzx eax, byte ptr [r14 + 0x20]', '17ca75f 410fb65621 movzx edx, byte ptr [r14 + 0x21]', '17ca764 41c6462001 mov byte ptr [r14 + 0x20], 1', '17ca769 3c01 cmp al, 1', '17ca76b 0f85e2000000 jne 0x17ca853', '17ca771 498b4e18 mov rcx, qword ptr [r14 + 0x18]', '17ca775 4885c9 test rcx, rcx', '17ca778 7465 je 0x17ca7df', '17ca77a 498b5610 mov rdx, qword ptr [r14 + 0x10]', '17ca77e 48ffc9 dec rcx', '17ca781 0fb602 movzx eax, byte ptr [rdx]', '17ca784 48ffc2 inc rdx', '17ca787 49895610 mov qword ptr [r14 + 0x10], rdx', '17ca78b 49894e18 mov qword ptr [r14 + 0x18], rcx', '17ca78f 84c0 test al, al', '17ca791 7856 js 0x17ca7e9', '17ca793 31f6 xor esi, esi', '17ca795 e9d0000000 jmp 0x17ca86a', '17ca7df c644240800 mov byte ptr [rsp + 8], 0', '17ca7e4 e94a040000 jmp 0x17cac33', '17ca7e9 40b6e0 mov sil, 0xe0', '17ca7ec 3cdf cmp al, 0xdf', '17ca7ee 777a ja 0x17ca86a', '17ca7f0 3c90 cmp al, 0x90', '17ca7f2 7324 jae 0x17ca818', '17ca818 3ca0 cmp al, 0xa0', '17ca81a 732a jae 0x17ca846', '17ca81c 240f and al, 0xf', '17ca81e 89c2 mov edx, eax', '17ca820 e916010000 jmp 0x17ca93b', '17ca846 89c2 mov edx, eax', '17ca848 80e21f and dl, 0x1f', '17ca84b 3cc0 cmp al, 0xc0', '17ca84d 0f82fd020000 jb 0x17cab50', '17ca853 0fb6f0 movzx esi, al', '17ca856 488d0d3b50cdfe lea rcx, [rip - 0x132afc5]', '17ca85d 48633cb1 movsxd rdi, dword ptr [rcx + rsi*4]', '17ca861 4801cf add rdi, rcx', '17ca864 ffe7 jmp rdi', '17ca93b 0fb6ea movzx ebp, dl', '17ca93e 410fb74622 movzx eax, word ptr [r14 + 0x22]', '17ca943 6685c0 test ax, ax', '17ca946 0f844b0b0000 je 0x17cb497', '17ca94c 66ffc8 dec ax', '17ca94f 6641894622 mov word ptr [r14 + 0x22], ax', '17ca954 0f845a050000 je 0x17caeb4', '17ca95a 81fd00000200 cmp ebp, 0x20000', '17ca960 41bc00000200 mov r12d, 0x20000', '17ca966 440f42e5 cmovb r12d, ebp', '17ca96a 85ed test ebp, ebp', '17ca96c 0f84a7030000 je 0x17cad19', '17ca972 468d3ce500000000 lea r15d, [r12*8]', '17ca97a 4c89ff mov rdi, r15', '17ca97d ff15fd4ad104 call qword ptr [rip + 0x4d14afd]', '17cab58 498b4610 mov rax, qword ptr [r14 + 0x10]', '17cab5c 498b4e18 mov rcx, qword ptr [r14 + 0x18]', '17cab60 4883f904 cmp rcx, 4', '17cab64 0f82b5000000 jb 0x17cac1f', '17cab6a 4883c1fc add rcx, -4', '17cab6e 8b28 mov ebp, dword ptr [rax]', '17cab70 4883c004 add rax, 4', '17cab74 0fcd bswap ebp', '17cab76 49894610 mov qword ptr [r14 + 0x10], rax', '17cab7a 49894e18 mov qword ptr [r14 + 0x18], rcx', '17cab7e e9bbfdffff jmp 0x17ca93e', '17cabe0 498b4610 mov rax, qword ptr [r14 + 0x10]', '17cabe4 498b4e18 mov rcx, qword ptr [r14 + 0x18]', '17cabe8 4883f902 cmp rcx, 2', '17cabec 7231 jb 0x17cac1f', '17cabee 4883c1fe add rcx, -2', '17cabf2 0fb710 movzx edx, word ptr [rax]', '17cabf5 66c1c208 rol dx, 8', '17cabf9 4883c002 add rax, 2', '17cabfd 49894610 mov qword ptr [r14 + 0x10], rax', '17cac01 49894e18 mov qword ptr [r14 + 0x18], rcx', '17cac05 0fb7ea movzx ebp, dx', '17cac08 e931fdffff jmp 0x17ca93e', '17cac1f 4801c8 add rax, rcx', '17cac22 49894610 mov qword ptr [r14 + 0x10], rax', '17cac26 49c7461800000000 mov qword ptr [r14 + 0x18], 0', '17cac2e c644240801 mov byte ptr [rsp + 8], 1', '17cac33 488d057620c504 lea rax, [rip + 0x4c52076]', '17cac3a 4889442410 mov qword ptr [rsp + 0x10], rax', '17cac3f e975020000 jmp 0x17caeb9', '17caeb4 c644240808 mov byte ptr [rsp + 8], 8', '17caeb9 48c7042401000000 mov qword ptr [rsp], 1', '17caec1 488b0424 mov rax, qword ptr [rsp]', '17caec5 488b4c2418 mov rcx, qword ptr [rsp + 0x18]', '17caeca 48894b18 mov qword ptr [rbx + 0x18], rcx', '17caece 488b4c2420 mov rcx, qword ptr [rsp + 0x20]', '17caed3 48894b20 mov qword ptr [rbx + 0x20], rcx', '17caed7 0fb64c2408 movzx ecx, byte ptr [rsp + 8]', '17caedc 884b08 mov byte ptr [rbx + 8], cl', '17caf12 488903 mov qword ptr [rbx], rax', '17caf15 4889d8 mov rax, rbx', '17cb497 488d3d2a45c504 lea rdi, [rip + 0x4c5452a]', '17cb49e ff15a443d104 call qword ptr [rip + 0x4d143a4]', 'rejected mutated reader: edge 17cabec: jae 0x17cac1f', "rustc 1.95.0 268 matches Counter({'enter': 120, 'error': 88, 'zero': 60})", "'2 ' -> 0 2 error 0", "'0 ddababab' -> 0 0 error 1", "'1 dcab' -> 0 1 error 1", "'0 90abcd' -> 2 0 zero", "'1 90abcd' -> 2 0 error 8", "'2 dd00020001abcd' -> 2 1 enter 131073 1048576"]

def offline_txt_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_OFFLINE_TXT_EXACT else 'offline.txt'

from pathlib import Path as _ExactPath
import json as _exact_json
_exact_dir = _ExactPath(__file__).resolve().parent
if offline_txt_exact_mismatch(open(_exact_dir / 'offline.txt').read().splitlines()):
    raise AssertionError('offline.txt exact mismatch')


packet = Path(__file__).resolve().parent
crate = Path('src/node115-nonce-ring')
work = Path('work/f02')
work.mkdir(exist_ok=True, parents=True)
digest = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
target = Path('artifacts/node/115/hl-node')
assert sha256(target.read_bytes()).hexdigest() == digest
print('RE-001 #3906 #115', digest, 'capstone', cs.__version__, 'elftools', elftools.__version__)
elf = ELFFile(target.open('rb'))
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True


def read(va, size):
    elf.stream.seek(next(elf.address_offsets(va, size)))
    data = elf.stream.read(size)
    assert len(data) == size
    return data


def body(fde, start, end):
    # .eh_frame pcrel sdata4 initial_location, followed by range
    length, cie, delta, size = struct.unpack('<IIiI', read(fde, 16))
    assert fde + 4 - cie == 0x103d604 and length >= 12
    assert fde + 8 + delta == start and start + size == end
    data = read(start, size)
    print(f'FDE {fde:x} {start:x}..{end:x}', sha256(data).hexdigest())
    return data


def decode(data, start):
    code = {i.address: i for i in md.disasm(data, start)}
    assert sum(i.size for i in code.values()) == len(data)
    return code


def rip(i):
    return i.address + i.size + i.operands[-1].mem.disp


caller = decode(body(0x11596c8, 0x2923c30, 0x2923d91), 0x2923c30)
base = 0x17ca720
reader = body(0x10854f8, base, 0x17cb54b)
assert caller[0x2923c4d].mnemonic == 'call' and caller[0x2923c4d].operands[0].imm == base
assert read(rip(caller[0x2923c3c]), caller[0x2923c48].operands[1].imm) == b'NonceSetDe'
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
        assert table + offset == at(dest).address
        widths[marker] = at(cmp_va).operands[1].imm
        print(f'table {table:x}[{marker:x}] -> {table+offset:x} width {widths[marker]}')
    assert at(0xab74).mnemonic == 'bswap' and at(0xabf5).op_str == 'dx, 8'
    assert at(0xac1f).op_str == 'rax, rcx' and at(0xac26).operands[1].imm == 0
    assert at(0xa94c).op_str == 'ax' and at(0xa94f).op_str == 'word ptr [r14 + 0x22], ax'
    assert at(0xa966).mnemonic == 'cmovb' and rip(at(0xb49e)) == 0x64df848
    tags = [at(x).operands[1].imm for x in (0xa7df, 0xac2e, 0xaeb4)]
    assert at(0xaeb9).operands[1].imm == 1
    assert at(0xaec1).op_str == "rax, qword ptr [rsp]"
    assert at(0xaed7).op_str == "ecx, byte ptr [rsp + 8]"
    assert at(0xaedc).op_str == "byte ptr [rbx + 8], cl"
    assert at(0xaf12).op_str == "qword ptr [rbx], rax"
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
    assert result == want, (case, result, want)
print('rustc 1.95.0', len(actual), 'matches', Counter(x.split()[2] for x in actual))
for example in ['2 ', '0 ddababab', '1 dcab', '0 90abcd', '1 90abcd', '2 dd00020001abcd']:
    print(repr(example), '->', actual[cases.index(example)])
