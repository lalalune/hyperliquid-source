"""Static operand analysis only. No target code is loaded as executable."""
import csv
import hashlib
import json
from pathlib import Path
import subprocess
import tempfile

import capstone as cs
from elftools.elf.elffile import ELFFile

def _strict_object_pairs_266_0034(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError("duplicate JSON key: %r" % (key,))
        obj[key] = value
    return obj



assert __debug__, "assertions required"
here = Path(__file__).resolve().parent
node = Path('artifacts/node/115/hl-node')
digest = hashlib.sha256(node.read_bytes()).hexdigest()
assert digest == 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
print('RE-011 #3918 Linux x86-64 #115', digest)
print('python3 research/work-items/RE-011-node115-i3918-b/replay.py')
stream = node.open('rb')
elf = ELFFile(stream)


def data(va, n):
    stream.seek(next(elf.address_offsets(va, n)))
    b = stream.read(n)
    assert len(b) == n
    return b


bounds = {0x434bda0: 0x434cfe6, 0x38c0510: 0x38c1033,
          0x4344040: 0x4344cee, 0x3d48970: 0x3d48ae2, 0x433e7a0: 0x434403c}
with open('work/index/node-115-fde.tsv') as f:
    got = {int(r['start_va'], 16): int(r['end_va'], 16)
           for r in csv.DictReader(f, delimiter='\t') if int(r['start_va'], 16) in bounds}
assert got == bounds
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True
ins = {}
for start, end in bounds.items():
    body = data(start, end-start)
    print(f'FDE {start:x}..{end:x} sha256={hashlib.sha256(body).hexdigest()}')
    if start in (0x434bda0, 0x38c0510, 0x4344040):
        for i in md.disasm(body, start):
            ins[i.address] = i
        assert i.address+i.size == end


def line(pc):
    i = ins[pc]
    return i.mnemonic + ' ' + i.op_str


def check(pc, expected):
    assert line(pc) == expected, (hex(pc), line(pc), expected)


def rip(pc):
    i = ins[pc]
    assert i.reg_name(i.operands[-1].mem.base) == 'rip'
    return pc+i.size+i.operands[-1].mem.disp


rel = {}
for row in subprocess.check_output(['readelf', '-rW', node], text=True).splitlines():
    fields = row.split()
    if len(fields) >= 4 and fields[2] == 'R_X86_64_RELATIVE':
        rel[int(fields[0], 16)] = int(fields[3], 16)
    if 'memcpy@' in row and 'GLOB_DAT' in row:
        rel[int(fields[0], 16)] = 'memcpy'
assert rel[rip(0x434c49d)] == rel[rip(0x434c53f)] == 'memcpy'
for pc, expect in {
    0x434c43c: 'lea rbx, [rbp + 0x38]', 0x434c47c: 'mov qword ptr [rsp + 0x5c0], 0',
    0x434c488: 'mov edx, 0xc0', 0x434c48d: 'lea rdi, [rsp + 0x5c8]',
    0x434c495: 'lea rsi, [rsp + 0x690]', 0x434c4a4: 'call r14',
    0x434c4cc: 'jmp 0x434ca6b', 0x434c517: 'lea rax, [r12 + 0xc0]',
    0x434c52c: 'mov edx, 0xc0', 0x434c531: 'lea r14, [rsp + 0x690]',
    0x434c539: 'mov rdi, r14', 0x434c53c: 'mov rsi, r12', 0x434c546: 'call r12',
    0x434c549: 'mov qword ptr [rsp + 0x5c0], 1', 0x434c555: 'mov edx, 0xc0',
    0x434c55a: 'lea rdi, [rsp + 0x5c8]', 0x434c562: 'mov rsi, r14',
    0x434c565: 'call r12', 0x434c5c0: 'je 0x434ca50',
    0x434ca6b: 'lea rdi, [rsp + 0x7c0]', 0x434ca73: 'lea rsi, [rsp + 0x5c0]',
    0x434ca7b: 'call 0x38c0510', 0x434caac: 'lea rsi, [rsp + 0x7c0]',
    0x434cab4: 'mov rdx, qword ptr [rsp + 0x68]', 0x434cabe: 'mov r8, qword ptr [rsp + 0x28]',
    0x434404a: 'sub rsp, 0x7c8', 0x4344061: 'mov r14, rdx',
    0x4344073: 'mov eax, dword ptr [rsi + 0x50]', 0x4344076: 'mov dword ptr [rsp + 0x220], eax',
    0x434407d: 'movups xmm0, xmmword ptr [rsi + 0x40]',
    0x4344081: 'movaps xmmword ptr [rsp + 0x210], xmm0',
    0x43440a0: 'mov eax, dword ptr [rsi + 0x50]', 0x43440a3: 'mov dword ptr [rsp + 0x560], eax',
    0x43440aa: 'movdqu xmm0, xmmword ptr [rsi + 0x40]',
    0x43440af: 'movdqa xmmword ptr [rsp + 0x550], xmm0',
    0x43440b8: 'lea rsi, [r8 + 0x20]', 0x43440c1: 'lea rdx, [rsp + 0x550]',
    0x43440c9: 'call 0x3d48970', 0x43440d7: 'mov qword ptr [rsp + 8], r14',
    0x43441ae: 'lea rbx, [rbp + 0x20]', 0x43441b2: 'lea rcx, [rbp + 0x54]',
    0x43443c9: 'movsxd rax, dword ptr [rcx + rax*4]', 0x43443cd: 'add rax, rcx',
    0x43443d0: 'jmp rax', 0x43444ac: 'mov rsi, r14', 0x43444af: 'mov ecx, 1',
    0x43444c4: 'cmp dword ptr [rsp + 0x50], 1', 0x43444c9: 'jne 0x4344513',
    0x4344501: 'call 0x43546d0', 0x4344506: 'mov byte ptr [r14 + 0x143], 0',
    0x43445b6: 'mov byte ptr [r14 + 0x143], 0',
}.items():
    check(pc, expect)

assert [pc for pc in ins if line(pc) == 'call 0x4344040'] == [0x434c10e, 0x434c8cd, 0x434cacb]
for write, site, arg in [(0x434c0e5, 0x434c10e, 1), (0x434c89f, 0x434c8cd, 1),
                         (0x434ca9d, 0x434cacb, 0)]:
    check(write, f'mov dword ptr [rsp], {arg}')
    print(f'{site:x} -> 4344040 arg7={arg}')
assert sum(ins[x].mnemonic == 'push' for x in ins if 0x4344040 <= x < 0x434404a) == 6
assert 6*8 + 8 + 0x7c8 == 0x800
window = next(w for w in json.load(open('research/byte-windows/fp-evm.json'), object_pairs_hook=_strict_object_pairs_266_0034)['windows']
              if w['start'] == 0x3d48970)
src = window['source']
assert hashlib.sha256(data(window['start'], 370)).hexdigest() == window['target_body_sha256']
rebuilt = Path(src['path']).read_bytes()[src['offset']:][:src['length']]
assert hashlib.sha256(rebuilt).hexdigest() == src['body_sha256']
print('43440c9 ->', window['id'], 'raw equal bytes', sum(a == b for a,b in zip(rebuilt,data(0x3d48970,370))))
table = rip(0x43443c2)
for index in range(5):
    pc = table + int.from_bytes(data(table+4*index, 4), 'little', signed=True)
    check(pc, 'lea rdi, [rsp + 0x6a0]')
    check(pc+14, 'mov r14, qword ptr [rsp + 8]')
    check(pc+19, 'mov r8, qword ptr [rsp + 0x10]')
    if pc+24 != 0x4344452:
        check(pc+24, 'jmp 0x4344452')
    assert ins[pc+8].mnemonic == "call"
    print(f'index={index} {pc:x} call [{rip(pc+8):x}] -> {rel[rip(pc+8)]:x}')
assert rel[rip(0x43444b4)] == 0x433e7a0
print('43444b4 -> [64e6e38] -> 433e7a0')


def project(item, poison=0xa5):
    """Propagate constants over decoded operands on the two fixed CFG paths."""
    tagged = (len(item) == 192).to_bytes(8, 'little') + item
    mem = dict(enumerate(tagged.ljust(200, bytes([poison])), 0x1000))
    regs = dict(rdi=0x2000, rsi=0x1000, rsp=0x3000)
    blocks = []
    allocations = {}
    pc = 0x38c0521  # after frame setup

    def read(addr, n):
        return bytes(mem[x] for x in range(addr, addr+n))

    def name(op):
        return {'eax':'rax', 'al':'rax', 'edi':'rdi', 'esi':'rsi', 'edx':'rdx',
                'ecx':'rcx', 'r14d':'r14', 'r15d':'r15'}.get(i.reg_name(op.reg), i.reg_name(op.reg))

    def addr(op):
        assert not op.mem.index
        base = i.reg_name(op.mem.base)
        return (pc+i.size if base == 'rip' else regs[base]) + op.mem.disp

    def val(op):
        if op.type == cs.CS_OP_IMM:
            return op.imm
        if op.type == cs.CS_OP_REG:
            return regs[name(op)] % (1 << (8*op.size))
        a = addr(op)
        if i.address == 0x38c07e9:
            return rel[a]
        raw = data(a, op.size) if i.reg_name(op.mem.base) == 'rip' else read(a, op.size)
        return int.from_bytes(raw, 'little')

    def put(op, value):
        if op.type == cs.CS_OP_REG:
            regs[name(op)] = value  # AL is only consumed as AL on these paths
        else:
            mem.update(enumerate(value.to_bytes(op.size, 'little'), addr(op)))

    for _ in range(180):
        if pc == 0x38c0e11:
            break
        i = ins[pc]
        op = i.operands
        m = i.mnemonic
        nxt = pc+i.size
        if m in ('mov', 'movups', 'movaps'):
            put(op[0], val(op[1]))
        elif m == 'lea':
            put(op[0], addr(op[1]))
        elif m == 'add':
            put(op[0], val(op[0])+val(op[1]))
        elif m in ('xor', 'xorps'):
            assert op[0].reg == op[1].reg
            put(op[0], 0)
        elif m == 'bswap':
            put(op[0], int.from_bytes(val(op[0]).to_bytes(8, 'little'), 'big'))
        elif m == 'cmp':
            zero = val(op[0]) == val(op[1])
        elif m == 'test':
            zero = (val(op[0]) & val(op[1])) == 0
        elif m in ('je','jne','jmp'):
            if m == 'jmp' or zero == (m == 'je'):
                nxt = val(op[0])
        elif m == 'call':
            if pc in (0x38c0730, 0x38c0782, 0x38c0799):
                assert rel[rip(pc)] == 0x6355830
                blocks.append(0x4000+len(blocks)*0x100)
                regs['rax'] = blocks[-1]
                allocations[blocks[-1]] = regs['rdi']
            else:
                assert pc in (0x38c07fa, 0x38c0832) and val(op[0]) == 0x635de30
                assert allocations.pop(regs['rdi']) == regs['rsi']
        else:
            raise ValueError(hex(pc), line(pc))
        pc = nxt
    else:
        raise ValueError('no join')
    cap, ptr, size = (int.from_bytes(read(x, 8), 'little') for x in (0x2000,0x2008,0x2010))
    assert cap == size and allocations == ({ptr: size} if size else {})
    assert size or ptr == 1
    return read(0x2018, 81), read(ptr, size)


# SIMD predicate at the common join. MOVD zeroes the remaining 12 lanes.
for pc, expected in {
    0x4344452:'movdqa xmm0, xmmword ptr [rsp + 0x210]',
    0x434445b:'movd xmm1, dword ptr [rsp + 0x220]',
    0x4344474:'pand xmm0, xmm1', 0x4344478:'pmovmskb ecx, xmm0',
    0x434447c:'xor eax, eax', 0x434447e:'cmp ecx, 0xffff', 0x4344484:'setne cl',
    0x4344487:'cmp byte ptr [rsp + 0x800], 0', 0x434448f:'jne 0x4344497',
    0x4344491:'mov al, cl', 0x4344493:'test eax, eax', 0x4344495:'jne 0x434449f',
    0x4344497:'mov byte ptr [r14 + 0x143], 1',
}.items():
    check(pc, expected)
for pc, reg in [(0x4344464, 'xmm1'), (0x434446c, 'xmm0')]:
    assert line(pc).startswith('pcmpeqb '+reg+', xmmword ptr [rip ')
lo, hi = (data(rip(pc),16) for pc in (0x434446c,0x4344464))


def flag(key, stack, prior, tail=hi):
    lanes = zip(key[:16], lo, key[16:]+bytes(12), tail)
    mask = sum((a == b and c == d) << k for k,(a,b,c,d) in enumerate(lanes))
    return 1 if stack or mask == ins[0x434447e].operands[1].imm else prior


items = []
for n in [56, 192]:
    for amount in [bytes(range(32)), bytes(32), bytes([255])*32]:
        item = bytearray(range(n))
        item[:32] = amount
        if n == 192:
            item[40:48] = bytes(8)
        items.append(item)
for pos in range(21):
    item = items[3].copy()
    item[128:148] = bytes([34])*20
    if pos < 20:
        item[128+pos] ^= 1
    items.append(item)

rows = bytearray()
expected = bytearray()
for idx, item in enumerate(items):
    fields, payload = project(item)
    assert project(item, 0x5a) == (fields,payload)
    if idx in (0,3):
        print(f'item={len(item)} gas/value/key/to/tag={fields.hex()} data={payload.hex()}')
    for stack in (0,1):
        for prior in (0,1):
            rows.extend([len(item), stack, prior])
            rows.extend(item)
            expected.extend(fields)
            expected.extend([flag(fields[40:60], stack, prior), 0])
            expected.extend(payload)

with tempfile.TemporaryDirectory(dir='work') as tmp:
    exe = Path(tmp)/'model'
    subprocess.run(['rustc','+1.95.0','--edition=2021','-O',here/'model.rs','-o',exe], check=True)
    actual = subprocess.check_output([exe], input=rows)
assert actual == expected
print(f'{len(items)*4} projections equal, {len(actual)} bytes, sha256={hashlib.sha256(actual).hexdigest()}')

# Perturb a decoded immediate in an isolated instruction, never the ELF.
saved = ins[0x38c070f]
changed = bytearray(saved.bytes)
changed[saved.imm_offset] ^= 4
ins[saved.address] = next(md.disasm(bytes(changed), saved.address))
bad = project(items[3])[1]
ins[saved.address] = saved
good = actual[3*4*83+83:3*4*83+151]
diff = [k for k,(a,b) in enumerate(zip(bad,good)) if a != b]
assert diff == list(range(16,36))
print('control +0xb0 -> +0xb4, differing calldata offsets',diff)
bad_tail = bytes([hi[0]^1])+hi[1:]
index = (len(items)-1)*4
assert flag(bytes([34])*20,0,0,bad_tail) != actual[3*4*83+(index-12)*151+81]
print('control high address lane 0 flipped: forced write lost on exact system key')
