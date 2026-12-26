"""Static BYTE caller checks and an offline differential against independent Rust."""
from collections import Counter
from hashlib import sha256
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

import capstone as cs
import elftools
from elftools.elf.elffile import ELFFile

ROOT = Path(__file__).resolve().parents[3]
PACKET = Path(__file__).resolve().parent
SRC = ROOT / 'src/node115-wide-byte-select'
sys.path.insert(0, str(ROOT / 'tools'))
from fde_extents import eh_frame_records

EXPECTED_OFFLINE_LOG_EXACT = ['RE-001 #3906 node115 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301 capstone 5.0.7 elftools 0.32', 'FDE e9ce8c CIE ca6ed8 [43352f0,4335379) 91bb3b777dc0a11d83080f40def59bbec98eec1490f24f6bf92e51d88f79f45c', '43352f0 488b4f30                 mov rcx, qword ptr [rdi + 0x30]', '43352f4 4883f902                 cmp rcx, 2', '43352f8 727c                     jb 0x4335376', '43352fa 48ffc9                   dec rcx', '43352fd 48894f30                 mov qword ptr [rdi + 0x30], rcx', '4335301 488b7728                 mov rsi, qword ptr [rdi + 0x28]', '4335305 48c1e105                 shl rcx, 5', '4335309 488d040e                 lea rax, [rsi + rcx]', '433530d 488b140e                 mov rdx, qword ptr [rsi + rcx]', '4335311 488b7c0e10               mov rdi, qword ptr [rsi + rcx + 0x10]', '4335316 480b7c0e08               or rdi, qword ptr [rsi + rcx + 8]', '433531b 480b7c0e18               or rdi, qword ptr [rsi + rcx + 0x18]', '4335320 0f94c1                   sete cl', '4335323 4883fa20                 cmp rdx, 0x20', '4335327 400f92c6                 setb sil', '433532b 4084f1                   test cl, sil', '433532e 741a                     je 0x433534a', '4335330 48f7d2                   not rdx', '4335333 0fb60c02                 movzx ecx, byte ptr [rdx + rax]', '4335337 0f57c0                   xorps xmm0, xmm0', '433533a 0f294424e8               movaps xmmword ptr [rsp - 0x18], xmm0', '433533f 48c74424f800000000       mov qword ptr [rsp - 8], 0', '4335348 eb13                     jmp 0x433535d', '433534a 0f57c0                   xorps xmm0, xmm0', '433534d 0f294424e8               movaps xmmword ptr [rsp - 0x18], xmm0', '4335352 48c74424f800000000       mov qword ptr [rsp - 8], 0', '433535b 31c9                     xor ecx, ecx', '433535d 488948e0                 mov qword ptr [rax - 0x20], rcx', '4335361 0f284424e8               movaps xmm0, xmmword ptr [rsp - 0x18]', '4335366 0f1140e8                 movups xmmword ptr [rax - 0x18], xmm0', '433536a 488b4c24f8               mov rcx, qword ptr [rsp - 8]', '433536f 488948f8                 mov qword ptr [rax - 8], rcx', '4335373 31c0                     xor eax, eax', '4335375 c3                       ret', '4335376 b02c                     mov al, 0x2c', '4335378 c3                       ret', 'BYTE slot 6485fc8 rela@b3dc0 c85f4806000000000800000000000000f052330400000000', 'BYTE slot 6486d30 rela@b5bf0 306d4806000000000800000000000000f052330400000000', 'memcpy GOT 64df508 rela@1639b0 08f54d060000000006000000070000000000000000000000', 'FDE 129a9e8 CIE 103d604 [433e7a0,434403c) 3648414576a0cdb68e4f3d715a813cdcfd68db9edc8bd019bbce39a90a20350e', 'base 6486c60 tariff block 7ca7b4+4 03000300030003000300030005000000', 'rejected BYTE tariff 259', '433edfc 488d355d7e1402           lea rsi, [rip + 0x2147e5d]', '433ee03 488dbc2420100000         lea rdi, [rsp + 0x1020]', '433ee0b ba00080000               mov edx, 0x800', '433ee10 ff15f2061a02             call qword ptr [rip + 0x21a06f2]', '433ee43 0f10056ab948fc           movups xmm0, xmmword ptr [rip - 0x3b74696]', '433ee4a 0f11842450180000         movups xmmword ptr [rsp + 0x1850], xmm0', '433ee90 4989c4                   mov r12, rax', '433ee93 488db42420100000         lea rsi, [rsp + 0x1020]', '433ee9b ba62080000               mov edx, 0x862', '433eea0 4889c7                   mov rdi, rax', '433eea3 488b055e061a02           mov rax, qword ptr [rip + 0x21a065e]', '433eeaa 44896c2478               mov dword ptr [rsp + 0x78], r13d', '433eeaf 4989c5                   mov r13, rax', '433eeb2 ffd0                     call rax', '433f0ac 4c89a424b0140000         mov qword ptr [rsp + 0x14b0], r12', '4340ad8 488b9c24b0140000         mov rbx, qword ptr [rsp + 0x14b0]', '4340ae0 488b8518010000           mov rax, qword ptr [rbp + 0x118]', '4340ae7 440fb638                 movzx r15d, byte ptr [rax]', '4340aeb 48ffc0                   inc rax', '4340aee 48898518010000           mov qword ptr [rbp + 0x118], rax', '4340af5 4a8b04fb                 mov rax, qword ptr [rbx + r15*8]', '4340af9 420fb78c7b00080000       movzx ecx, word ptr [rbx + r15*2 + 0x800]', '4340b02 48298d88010000           sub qword ptr [rbp + 0x188], rcx', '4340b09 7221                     jb 0x4340b2c', '4340b0b 4889ef                   mov rdi, rbp', '4340b0e 4c89f6                   mov rsi, r14', '4340b11 ffd0                     call rax', '4340b13 84c0                     test al, al', '4340b15 7517                     jne 0x4340b2e', '4340b17 4180c760                 add r15b, 0x60', '4340b1b 4180ff05                 cmp r15b, 5', '4340b1f 7224                     jb 0x4340b45', '4340b21 80bd4901000000           cmp byte ptr [rbp + 0x149], 0', '4340b28 75b6                     jne 0x4340ae0', '4340b2a eb34                     jmp 0x4340b60', '4340b2c b020                     mov al, 0x20', 'rejected loop 4340b09 jae 0x4340b2c != jb 0x4340b2c', 'FDE 129aae4 CIE 103d604 [4345480,434ab9a) 7c79b04a41620860cbbe2c9fd82dbf0cc4cffe4f26a111e5908170eb87181efd', 'base 6485ef8 tariff block 7ca7b4+4 03000300030003000300030005000000', 'rejected BYTE tariff 259', '434571c 488d35d5071402           lea rsi, [rip + 0x21407d5]', '4345723 488dbc24800b0000         lea rdi, [rsp + 0xb80]', '434572b ba00080000               mov edx, 0x800', '4345730 ff15d29d1902             call qword ptr [rip + 0x2199dd2]', '4345763 0f10054a5048fc           movups xmm0, xmmword ptr [rip - 0x3b7afb6]', '434576a 0f118424b0130000         movups xmmword ptr [rsp + 0x13b0], xmm0', '43457b0 4989c4                   mov r12, rax', '43457c1 488db424800b0000         lea rsi, [rsp + 0xb80]', '43457c9 ba62080000               mov edx, 0x862', '43457ce 4889c7                   mov rdi, rax', '43457d1 488b2d309d1902           mov rbp, qword ptr [rip + 0x2199d30]', '43457d8 ffd5                     call rbp', '43459eb 4c89a424600f0000         mov qword ptr [rsp + 0xf60], r12', '4347cdd 488b9c24600f0000         mov rbx, qword ptr [rsp + 0xf60]', '4347d00 498b8618010000           mov rax, qword ptr [r14 + 0x118]', '4347d07 0fb608                   movzx ecx, byte ptr [rax]', '4347d0a 48ffc0                   inc rax', '4347d0d 49898618010000           mov qword ptr [r14 + 0x118], rax', '4347d14 488b04cb                 mov rax, qword ptr [rbx + rcx*8]', '4347d18 0fb78c4b00080000         movzx ecx, word ptr [rbx + rcx*2 + 0x800]', '4347d20 49298e88010000           sub qword ptr [r14 + 0x188], rcx', '4347d27 7217                     jb 0x4347d40', '4347d29 4c89f7                   mov rdi, r14', '4347d2c 4c89e6                   mov rsi, r12', '4347d2f ffd0                     call rax', '4347d31 84c0                     test al, al', '4347d33 74cb                     je 0x4347d00', '4347d35 eb0b                     jmp 0x4347d42', '4347d37 660f1f840000000000       nop word ptr [rax + rax]', '4347d40 b020                     mov al, 0x20', 'rejected loop 4347d27 jae 0x4347d40 != jb 0x4347d40', 'Cargo.lock 5bfcc546b7ad6e5c4415609cd864a254239d5c98b2ba3c519de1f74fdec3a380', 'Cargo.toml 6350efc920640f7fa38745720b0e132c7adf3460bc48b305d1d6fb3b16358791', 'lib.rs 240f6447ef4f0790df53cbbcdbc826d8ad44ba5041e0a5de51509d013de69233', 'tests/dispatch.rs 97e834a1ef9909a52878ddec66ce92f1d08ef05059a74d12aed1261368f4d5fa', 'tests/vectors.rs 406a6732c4d3cd21add0588176b69b6fc8febcd600dfd5baf632f6b646ada14e', 'rustc 1.95.0 (59807616e 2026-04-14)', 'Rust rows 888 mismatches 0 {32: 444, 44: 222, 0: 222} stdout sha256 f5c3dfc43147c376ae717895a9489133c4d94e3803e668dd73dc6d63bfa0956f']

def offline_log_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_OFFLINE_LOG_EXACT else 'offline.log'

from pathlib import Path as _ExactPath
import json as _exact_json
_exact_dir = _ExactPath(__file__).resolve().parent
if offline_log_exact_mismatch(open(_exact_dir / 'offline.log').read().splitlines()):
    raise AssertionError('offline.log exact mismatch')


DIGEST = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
LEAF = 0x43352f0
OP = 0x1a
MD = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
MD.detail = True


def require(ok, message):
    if not ok:
        raise ValueError(message)


def report(ins):
    print(f'{ins.address:x} {ins.bytes.hex():24} {ins.mnemonic} {ins.op_str}'.rstrip())


def rip(ins):
    require(ins.operands[-1].mem.base == cs.x86.X86_REG_RIP, 'not RIP relative')
    return ins.address + ins.size + ins.disp


def walk(code, start, stop):
    """Intraprocedural ordinary edges, assuming returning calls."""
    todo, seen = [start], set()
    while todo:
        pc = todo.pop()
        if pc in seen:
            continue
        if pc == stop:
            return True
        if pc not in code:
            continue
        seen.add(pc)
        i = code[pc]
        if i.group(cs.CS_GRP_JUMP) and i.operands[0].type == cs.CS_OP_IMM:
            todo.append(i.operands[0].imm)
        if i.mnemonic not in ('jmp', 'ret', 'int3', 'ud2'):
            todo.append(pc + i.size)
    return seen if stop is None else False


def check_loop(seq, frame, index, failure):
    def op(n):
        return seq[n].mnemonic + ' ' + seq[n].op_str

    expected = [
        f'mov rax, qword ptr [{frame} + 0x118]',
        f'movzx {"r15d" if index == "r15" else "ecx"}, byte ptr [rax]',
        'inc rax', f'mov qword ptr [{frame} + 0x118], rax',
        f'mov rax, qword ptr [rbx + {index}*8]',
        f'movzx ecx, word ptr [rbx + {index}*2 + 0x800]',
        f'sub qword ptr [{frame} + 0x188], rcx', f'jb {failure:#x}',
        f'mov rdi, {frame}', 'mov rsi, r14' if index == 'r15' else 'mov rsi, r12',
        'call rax', 'test al, al',
    ]
    for n, wanted in enumerate(expected):
        require(op(n) == wanted, f'loop {seq[n].address:x} {op(n)} != {wanted}')
    if frame == 'rbp':
        require(op(12) == f'jne {failure+2:#x}', 'AL nonzero')
    else:
        require(op(12) == f'je {seq[0].address:#x}' and
                op(13) == f'jmp {failure+2:#x}', 'AL zero')
    require(seq[-1].address == failure and op(-1) == 'mov al, 0x20', 'borrow status')
    return seq[-1].operands[1].imm


def reject(fn, *args):
    try:
        fn(*args)
    except ValueError as exc:
        print('rejected', exc)
        return
    raise ValueError('mutation escaped')


def check_cost(chunk, offset):
    value = struct.unpack_from('<H', chunk, offset)[0]
    require(value == 3, f'BYTE tariff {value}')
    return value


def analyze(path):
    data = path.read_bytes()
    require(sha256(data).hexdigest() == DIGEST, 'wrong node')
    print('RE-001 #3906 node115', DIGEST, 'capstone', cs.__version__, 'elftools', elftools.__version__)
    _, records = eh_frame_records(data)
    bounds = {r['start']: r for r in records}
    with path.open('rb') as stream:
        elf = ELFFile(stream)
        def read(va, size):
            off, = elf.address_offsets(va, size)
            return data[off:off+size]

        def decode(start, end):
            r = bounds[start]
            require(r['end'] == end, 'FDE end')
            raw = read(start, end-start)
            print(f"FDE {r['fde']:x} CIE {r['cie']:x} [{start:x},{end:x})", sha256(raw).hexdigest())
            code = {i.address: i for i in MD.disasm(raw, start)}
            require(sum(i.size for i in code.values()) == len(raw), 'incomplete decode')
            return code

        leaf = decode(LEAF, 0x4335379)
        require(walk(leaf, LEAF, None) == set(leaf) and len(leaf) == 36, 'leaf reachability')
        for i in leaf.values():
            report(i)
        depth_min = leaf[0x43352f4].operands[1].imm
        limit = leaf[0x4335323].operands[1].imm
        under = leaf[0x4335376].operands[1].imm
        require((depth_min, limit, under) == (2, 32, 44), 'leaf constants')
        rel = elf.get_section_by_name('.rela.dyn')
        sym = elf.get_section(rel['sh_link'])
        refs = {}
        for off in range(rel['sh_offset'], rel['sh_offset'] + rel['sh_size'], 24):
            slot, info, addend = struct.unpack_from('<QQq', data, off)
            if slot == 0x64df508:
                require(info & 0xffffffff == 6 and sym.get_symbol(info >> 32).name == 'memcpy', 'import')
                print(f'memcpy GOT {slot:x} rela@{off:x}', data[off:off+24].hex())
                memcpy = slot
            if info == 8 and addend == LEAF:
                refs[slot] = off
                print(f'BYTE slot {slot:x} rela@{off:x}', data[off:off+24].hex())
        require(set(refs) == {0x6485fc8, 0x6486d30}, 'BYTE refs')
        pairs = []
        for start, end, init, copy, save, reload, loop, failure, frame, index in [
            (0x433e7a0, 0x434403c, 0x433edfc, 0x433ee93, 0x433f0ac, 0x4340ad8,
             0x4340ae0, 0x4340b2c, 'rbp', 'r15'),
            (0x4345480, 0x434ab9a, 0x434571c, 0x43457c1, 0x43459eb, 0x4347cdd,
             0x4347d00, 0x4347d40, 'r14', 'rcx'),
        ]:
            c = decode(start, end)
            waypoints = [start, init, copy, save, reload, loop, failure]
            for a, b in zip(waypoints, waypoints[1:]):
                require(walk(c, a, b), f'CFG {a:x}->{b:x}')
            first = [i for a, i in c.items() if init <= a < init+26]
            base = rip(first[0])
            stack = first[1].disp
            require(base + 8*OP in refs and first[2].operands[1].imm == 2048
                    and rip(first[3]) == memcpy, 'template copy')
            require(first[0].op_str.startswith('rsi, [rip') and
                    first[1].op_str.startswith('rdi, [rsp') and
                    first[2].op_str == 'edx, 0x800' and first[3].mnemonic == 'call',
                    'template ABI')
            block = c[init+0x47]
            store = c[init+0x4e]
            require(block.mnemonic == store.mnemonic == 'movups', 'cost block')
            require(block.op_str.startswith('xmm0, xmmword ptr [rip') and
                    store.op_str.startswith('xmmword ptr [rsp') and
                    store.op_str.endswith(', xmm0'), 'tariff transfer')
            chunk = read(rip(block), 16)
            offset = stack + 0x800 + 2*OP - store.disp
            price = check_cost(chunk, offset)
            print(f'base {base:x} tariff block {rip(block):x}+{offset}', chunk.hex())
            changed = bytearray(chunk)
            changed[offset+1] ^= 1
            reject(check_cost, changed, offset)
            second = [i for a, i in c.items() if copy <= a < copy+34]
            second = second[:next(j for j, i in enumerate(second) if i.mnemonic == 'call')+1]
            require(second[0].disp == stack and second[1].operands[1].imm == 0x862
                    and rip(second[3]) == memcpy and second[2].op_str == 'rdi, rax', 'prefix copy')
            require(c[init+0x94].op_str == 'r12, rax' and
                    second[0].op_str.startswith('rsi, [rsp') and
                    second[1].op_str == 'edx, 0x862' and
                    second[3].op_str.split(',')[0] == second[-1].op_str,
                    'prefix ABI')
            require(c[save].disp == c[reload].disp and c[save].op_str.endswith(', r12')
                    and c[reload].op_str.startswith('rbx,'), 'table spill')
            seq = [i for a, i in c.items() if loop <= a <= failure]
            status = check_loop(seq, frame, index, failure)
            for i in first + [block, store, c[init+0x94]] + second + [c[save], c[reload]] + seq:
                report(i)
            raw = bytearray(read(loop, failure+2-loop))
            raw[seq[7].address-loop] ^= 1
            reject(check_loop, list(MD.disasm(raw, loop)), frame, index, failure)
            pairs.append((base, price, status))
        require(len(set(b for b, _, _ in pairs)) == 2 and pairs[0][1:] == pairs[1][1:], 'consumers')
        return (*pairs[0][1:], depth_min, limit, under)


def compare(price, borrow, depth_min, limit, under):
    requests, expected = [], []
    counts = Counter()
    mask = (1 << 64) - 1
    for gas in (0, 1, 2, 3, 4, mask):
        for depth in range(4):
            for index in [*range(33), 1 << 63, 1 << 64, 1 << 128, (1 << 255) + 31]:
                slots = bytearray(range(128))
                if depth >= 2:
                    slots[32*(depth-1):32*depth] = index.to_bytes(32, 'little')
                requests.append(f'{depth} {gas} {slots.hex()}')
                normal = gas >= price and depth >= depth_min
                status = borrow if gas < price else under if depth < depth_min else 0
                if normal:
                    pos = (depth-2)*32
                    word = int.from_bytes(slots[pos:pos+32], 'little')
                    result = (word >> (8*(31-index))) & 255 if index < limit else 0
                    slots[pos:pos+32] = result.to_bytes(32, 'little')
                counts[status] += 1
                expected.append(f'{0x1235} {(gas-price)&mask} {depth-int(normal)} '
                                f'{status} {int(normal)} {slots.hex()}')
    for file in ('Cargo.lock', 'Cargo.toml', 'lib.rs', 'tests/dispatch.rs', 'tests/vectors.rs'):
        print(file, sha256((SRC/file).read_bytes()).hexdigest())
    rustc = ['rustc', '+1.95.0']
    print(subprocess.check_output(rustc + ['-V'], text=True).strip())
    with tempfile.TemporaryDirectory(dir=ROOT/'work') as tmp:
        lib = Path(tmp)/'libnode115_wide_byte_select.rlib'
        probe = Path(tmp)/'probe'
        args = rustc + ['--edition=2024', '-O']
        subprocess.run(args + ['--crate-type=rlib', '--crate-name=node115_wide_byte_select',
                               str(SRC/'lib.rs'), '-o', str(lib)], check=True)
        subprocess.run(args + [str(PACKET/'probe.rs'), '--extern',
                               f'node115_wide_byte_select={lib}', '-o', str(probe)], check=True)
        output = subprocess.check_output([str(probe)], input='\n'.join(requests)+'\n', text=True)
    for request, got, wanted in zip(requests, output.splitlines(), expected, strict=True):
        require(got == wanted, f'{request} yielded {got}, expected {wanted}')
    print('Rust rows', len(expected), 'mismatches 0', dict(counts),
          'stdout sha256', sha256(output.encode()).hexdigest())


if __name__ == '__main__':
    compare(*analyze(ROOT/'artifacts/node/115/hl-node'))
