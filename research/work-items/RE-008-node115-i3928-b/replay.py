"""Offline #115 arm 9 clone, borrow and release checks."""
import hashlib
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

import capstone

sys.path.insert(0, 'tools')
import x86_115 as x

HERE = Path(__file__).resolve().parent
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
ARM, RING, TREE, FORCE = 0x2399040, 0x24ea0d0, 0x245deb0, 0x36c93c0
EX = x.HEAP_BASE
STORE, PAY, OUT, HIST, SRC = (EX + i for i in (0x3f08, 0x5000, 0x6000, 0x7000, 0x8000))
FLAG = 1 << 63
LIMIT = 0xccccccccccccccc
REAL = {RING, TREE, FORCE, 0x25150b0, 0x15ed960, 0x162a9a0,
        0x16290d0, 0x4551810, 0x392ffe0, 0x3909890}
SLOTS = (0x64e50e8, 0x64df480, 0x64df4a0, 0x64e0f70, 0x64e0f78, 0x64e0aa0)


def check(cond, why):
    if not cond:
        raise ValueError(why)


def trial(image, kind, n, epoch, patches=None):
    m = x.Machine(image, patches)
    mem = m.memory
    mem.reset()
    mem.statics[0x64f01d8] = 0
    m.real = REAL
    for slot in SLOTS:
        mem.statics[slot] = image.relative()[slot]
    mem.statics[0x64df508] = 0x64df508
    r = lambda i: m.regs[i]
    read = mem.read

    def pack(p, fmt, *args):
        mem.put_bytes(p, struct.pack('<' + fmt, *args))

    pack(EX+0xb9a, 'B', 3)
    pack(STORE, '4Q', 1, HIST, 0, 1)
    pack(HIST, 'Q', 5)
    pack(STORE+64, '3I', 0xf6401a, 70, 789)
    pack(STORE+80, '3Q', 3, 5, 7)
    pack(PAY+32, '2Q', epoch, 0x123456789abcdef0)

    def row(i):
        return bytes([i]) + bytes((j*13 + i*17) % 256 for j in range(1, 104))

    def node(p, ids, parent=0, idx=0):
        pack(p+352, 'Q', parent)
        pack(p+1152, 'HH', idx, len(ids))
        for j, i in enumerate(ids):
            mem.put_bytes(p+j*32, row(i)[:32])
            mem.put_bytes(p+360+j*72, row(i)[32:])

    if kind == 'ring':
        cap, head = n+3, n+2
        pack(PAY, '4Q', cap, SRC, head, n)
        for i in range(n):
            mem.put_bytes(SRC+104*((head+i) % cap), row(i))
    else:
        pack(PAY, '4Q', FLAG, SRC if n else 0, int(n > 11), n)
        if n == 35:
            node(SRC, [11, 23])
            for j in range(3):
                child = SRC + (j+1)*2048
                pack(SRC+1160+8*j, "Q", child)
                node(child, range(j*12, j*12+11), SRC, j)
        elif n > 11:
            node(SRC, [6])
            pack(SRC+1160, '2Q', SRC+2048, SRC+4096)
            node(SRC+2048, range(6), SRC)
            node(SRC+4096, range(7, n), SRC, 1)
        elif n:
            node(SRC, range(n))
    before = mem.bytes_at(EX, 0xa000)
    live, sizes, rows = {}, [], []

    def alloc(machine):
        size = r(x.RDI)
        ptr = EX+0x10000+len(sizes)*0x1000
        check(0 < size <= 4096, 'allocation size')
        sizes.append(size)
        live[ptr] = size
        machine.regs[x.RAX] = ptr

    def release(machine):
        ptr = r(x.RDI)
        check(ptr in live, 'foreign or duplicate free')
        live.pop(ptr)

    def copy(machine):
        mem.copy(r(x.RDI), r(x.RSI), r(x.RDX))
        machine.regs[x.RAX] = r(x.RDI)

    def walk(p, height, parent=0, idx=0):
        check(live.pop(p, None) == (1256 if height else 1160), 'node ownership')
        check(read(p+352, 8) == parent and (not parent or read(p+1152, 2) == idx), 'backlink')
        length = read(p+1154, 2)
        check(0 < length <= 11, 'node length')
        for j in range(length+1):
            if height:
                walk(read(p+1160+8*j, 8), height-1, p, j)
            if j < length:
                rows.append(mem.bytes_at(p+32*j, 32)+mem.bytes_at(p+360+72*j, 72))

    def inspect():
        check((r(x.RSI), r(x.RDX)) == (STORE, 3), 'store/mode')
        a, p, h, count, e, nonce = struct.unpack('<6Q', mem.bytes_at(r(x.RCX), 48))
        check((count, e, nonce) == (n, epoch, 0x123456789abcdef0), 'request words')
        if kind == 'ring':
            check((a, h) == (n, 0) and (not n or live.get(p) == n*104), 'ring header')
            rows.extend(mem.bytes_at(p+104*i, 104) for i in range(n))
        else:
            check(a == FLAG and (h == int(n > 11) if n else p == 0), 'tree header')
            saved = live.copy()
            if n:
                walk(p, h)
            check(not live, 'orphan')
            live.update(saved)

    step = m.step

    def observe(ins):
        if ins.va == FORCE:
            inspect()
        return step(ins)

    m.step = observe
    m.slots = {0x6355830: alloc, 0x635de30: release, 0x64df508: copy}
    ret = m.run(ARM, {x.RDI: OUT, x.RSI: PAY, x.RDX: 0, x.RCX: EX})
    check(ret == OUT and read(OUT, 1) == 15 and FORCE in m.seen, 'arm return')
    check(not live, 'leak')
    check(before[:0x6000] == mem.bytes_at(EX, 0x6000) and
          before[0x7000:] == mem.bytes_at(HIST, 0x3000), 'input/store changed')
    code = read(OUT+16, 2)
    if code == 0x154:
        check(read(OUT+24, 8) == epoch, 'epoch payload')
    return b''.join(rows), code, sizes, m.seen


def audit(image):
    decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    ops = {}
    for start in sorted(REAL | {ARM}):
        _, end = image.exact_fde(start)
        pos = image.offset(start)
        body = image.blob[pos:pos+end-start]
        instructions = list(decoder.disasm(body, start))
        check(sum(i.size for i in instructions) == len(body), 'decode')
        ops.update((i.address, i) for i in instructions)
        print(f'FDE {start:#x}..{end:#x} instructions={len(instructions)}')
    for pc, dest in [(0x239908d, TREE), (0x239909c, RING), (0x245dee6, TREE),
                     (0x245e00e, TREE), (0x24ea3c2, 0x25150b0),
                     (0x36c9758, 0x392ffe0), (0x36c9876, 0x3909890)]:
        ins = ops[pc]
        check(ins.mnemonic == 'call' and int(ins.op_str, 16) == dest, 'direct edge')
        print(f'{pc:#x} {ins.mnemonic} {ins.op_str}')
    call = ops[0x2399113]
    check(call.bytes[:2] == b'\xff\x15' and
          call.address+6+struct.unpack('<i', call.bytes[2:])[0] == SLOTS[0], 'slot')
    for slot, dest in zip(SLOTS, (FORCE, 0x6355830, 0x635de30, 0x15ed960, 0x162a9a0, 0x16290d0)):
        check(image.relative()[slot] == dest, 'relative relocation')
        print(f'RELATIVE {slot:#x} -> {dest:#x}')
    symbol, = [i for slot, typ, add, i in image.relocations()
               if slot == 0x64df508 and typ == 6 and not add]
    name = struct.unpack_from('<I', image.blob, image.named['.dynsym']['offset']+24*symbol)[0]
    pos = image.named['.dynstr']['offset']+name
    check(image.blob[pos:pos+7] == b'memcpy\0', 'copy import')
    return ops


def compare(binary):
    image = x.load_image(expected=SHA)
    print('RE-008 #3928 Linux x86-64 node #115', SHA)
    ops = audit(image)
    visited = set()
    cases = [('ring', 0), ('ring', 1), ('ring', 5), ('tree', 0),
             ('tree', 11), ('tree', 13), ('tree', 35)]
    expected = {}
    for kind, n in cases:
        for epoch in (6, LIMIT):
            oracle = subprocess.check_output([binary, kind, str(n), str(epoch)])
            rows, code, sizes, seen = trial(image, kind, n, epoch)
            check(seen <= ops.keys(), 'unverified instruction boundary')
            visited.update(seen)
            check(struct.pack('<H', code)+rows == oracle, 'Rust mismatch')
            check((TREE in seen) == (kind == 'tree' and n > 0) and
                  (RING in seen) == (kind == 'ring'), 'clone dispatch')
            expected[kind, n, epoch] = rows
            print(kind, n, hex(epoch), hex(code), sizes, 'live=0 equal_bytes=', len(rows),
                  hashlib.sha256(rows).hexdigest()[:16])
    check(REAL <= visited, 'unvisited callee')
    print('distinct visited instruction starts', len(visited))
    for kind, n, pc, old, new in [('ring', 5, 0x2515116, 0x40, 0x38),
                                  ('tree', 35, 0x245e262, 0x40, 0x38)]:
        ins = next(i for i in ops.values() if i.address <= pc < i.address+i.size)
        check(ins.bytes[pc-ins.address] == old, 'control original')
        altered, code, _, seen = trial(image, kind, n, LIMIT, {pc: new})
        baseline = expected[kind, n, LIMIT]
        check(ins.address in seen and code == 0x154 and len(baseline) == len(altered), 'control path')
        diff = [i for i, (a, b) in enumerate(zip(baseline, altered)) if a != b]
        check(diff, 'undetected corruption')
        print(f'rejected {pc:#x} {old:#x}->{new:#x} {ins.mnemonic} {ins.op_str}',
              'same_error=0x154 first_offset=', diff[0], 'different_bytes=', len(diff))


with tempfile.TemporaryDirectory(dir='work') as temp:
    binary = Path(temp) / 'model'
    subprocess.run(['rustc', '+1.95.0', '--edition=2021', '-O', HERE/'model.rs',
                    '-o', binary], check=True)
    compare(binary)
