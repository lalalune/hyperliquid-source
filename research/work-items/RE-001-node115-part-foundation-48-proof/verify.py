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

DIGEST = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
LEAF = 0x43352f0
OP = 0x1a
MD = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
MD.detail = True


def require(ok, message):
    if not ok:
        raise ValueError(message)


def report(ins):
    print(f'{ins.address:x} {ins.bytes.hex():24} {ins.mnemonic} {ins.op_str}'.rstrip(), flush=True)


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
        print('rejected', exc, flush=True)
        return
    raise ValueError('mutation escaped')


def check_cost(chunk, offset):
    value = struct.unpack_from('<H', chunk, offset)[0]
    require(value == 3, f'BYTE tariff {value}')
    return value


def analyze(path):
    data = path.read_bytes()
    require(sha256(data).hexdigest() == DIGEST, 'wrong node')
    print('RE-001 #3906 node115', DIGEST, 'capstone', cs.__version__, 'elftools', elftools.__version__, flush=True)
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
            print(f"FDE {r['fde']:x} CIE {r['cie']:x} [{start:x},{end:x})", sha256(raw).hexdigest(), flush=True)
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
                print(f'memcpy GOT {slot:x} rela@{off:x}', data[off:off+24].hex(), flush=True)
                memcpy = slot
            if info == 8 and addend == LEAF:
                refs[slot] = off
                print(f'BYTE slot {slot:x} rela@{off:x}', data[off:off+24].hex(), flush=True)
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
            print(f'base {base:x} tariff block {rip(block):x}+{offset}', chunk.hex(), flush=True)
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
        print(file, sha256((SRC/file).read_bytes()).hexdigest(), flush=True)
    rustc = ['rustc', '+1.95.0']
    print(subprocess.check_output(rustc + ['-V'], text=True).strip(), flush=True)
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
          'stdout sha256', sha256(output.encode()).hexdigest(), flush=True)


if __name__ == '__main__':
    compare(*analyze(ROOT/'artifacts/node/115/hl-node'))
