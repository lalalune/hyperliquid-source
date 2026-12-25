"""RE-009 #3910. Place new Rust objects by the disjoint witnesses from point-placement."""
from copy import copy
from hashlib import sha256
import struct

from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from capstone.x86 import X86_OP_IMM

from refs import require, raw_equal

JOIN, POLL, TWIN = 0x29b0880, 0x2a191e0, 0x2c7f720
SIZES = {JOIN: 227, POLL: 967, TWIN: 227}
CS = Cs(CS_ARCH_X86, CS_MODE_64)
CS.detail = True


def sha(data):
    return sha256(data).hexdigest()


def mask(data, fields):
    return raw_equal.closure.masked(data, [(a, 4) for a in fields])


def one(values):
    values = set(values)
    require(len(values) == 1, f'ambiguous placement: {values}')
    return values.pop()


def blinded(target, fill=0xcc):
    """Reuse only the node's .rela.dyn mappings, PLT and FDE extents. Redact all three subjects."""
    shadow = copy(target)
    shadow.elf = copy(target.elf)
    buf = bytearray(shadow.elf.data)
    sec = shadow.elf.secs['.text']
    for a, n in SIZES.items():
        require(shadow.elf.fdes[a]['end'] == a+n, 'extent')
        start = a - sec['address'] + sec['offset']
        buf[start:start+n] = bytes([fill]) * n
    shadow.elf.data = bytes(buf)
    return shadow


def contract(t, nested):
    """No observed subject operands or records as input. All sites are instruction starts."""
    def body(a):
        require(a not in SIZES, 'subject witness')
        return t.elf.body(a, t.elf.fdes[a]['end'] - a)

    def edge(a, offset):
        for ins in CS.disasm(body(a), a):
            if ins.address == a + offset:
                if ins.mnemonic in ('jmp', 'call') and ins.operands[0].type == X86_OP_IMM:
                    return ins.operands[0].imm
                require('rip' in ins.op_str, 'RIP-relative witness')
                return ins.address + ins.size + ins.disp
        raise ValueError(f'missing witness {a:#x}+{offset:#x}')

    def same(*sites):
        return one(edge(*site) for site in sites)

    def got(dest):
        require(dest in t.elf.fdes and dest not in SIZES, 'library FDE')
        return one(t.node.slots[dest])

    def single(size, test):
        return one(a for a, f in t.elf.fdes.items() if a not in SIZES and f['end'] == a+size
                   and test(a, body(a)))

    def literal(data):
        ro = t.elf.secs['.rodata']
        b = t.read(ro['address'], ro['size'])
        require(b.count(data) == 1, 'unique constant')
        return ro['address'] + b.index(data)

    fmt = same((0x2a0acc0, 0x21f), (0x2a04070, 0x34e), (0x2cb1eb0, 0x2f1))
    template = same((0x2698760, 0x288), (0x2698b20, 0x2d4))
    require(t.read(template, 6) == b'\xc0\x02: \xc0\0', 'format string')
    diagnostic = [edge(0x2a04070, 0x388), edge(0x2cb1eb0, 0x32b)]
    cleanup = [edge(0x29e32d0, 0x175), edge(0x2c881e0, 0xd68)]
    for pair, n, sites in ((diagnostic, 58, (0x18, 0x21, 0x35)), (cleanup, 135, (0x46, 0x79, 0x82))):
        require(pair[0] != pair[1] and all(len(body(a)) == n for a in pair), 'clone pair')
        for off in sites:
            same((pair[0], off), (pair[1], off))

    free, panic, unwind = got(0x635de30), got(0x1680cab), t.node.plt['_Unwind_Resume']
    memcpy = one(t.node.imports['memcpy'])
    bases = {a: {0x13: fmt, 0x24: got(0x5ce1860), 0x30: template, 0x38: diagnostic[i],
                 0x7f: free, 0xb9: free, 0xc1: unwind, 0xd1: cleanup[i], 0xd9: unwind, 0xdf: panic}
             for i, a in enumerate((JOIN, TWIN))}

    table = edge(0x2a0e800, 0x1e) + 16
    require(table + 32 == edge(0x2a19940, 0xe), 'two four-arm tables')
    task = same((0x2a0acc0, 0x309), (0x2a225c0, 0x41f), (0x2a2a0e0, 0x43a))
    base = same((0x2a0acc0, 0x524), (0x2a225c0, 0xbed), (0x2a2a0e0, 0x1459))
    require(t.location(task) == ['base/src/lu.rs', 116, 5] and
            t.location(base) == ['base/src/lu.rs', 111, 16], 'base locations')
    path = literal(b'db/src/block_reader.rs')
    point = one(a for a, v in t.node.pointer.items() if v == path and
                t.location(a) == ['db/src/block_reader.rs', 27, 70])
    label = edge(0x2a0acc0, 0x213)
    require(t.read(t.node.pointer[label], 17) == b'evm_archive_block', 'reader label')
    run = 0x2b2be60
    require(edge(run, 0x218) == 0x2698f40, 'point-task reader')
    task_table = one(a for a, v in t.node.pointer.items() if v == run and
                     t.node.pointer.get(a+24) == 0x2b16f30 and
                     t.read(a+56, 24) == struct.pack('<QQQ', 1056, 32, 48))
    spawn = single(747, lambda a, b: a + 0xc8 + struct.unpack_from('<i', b, 0xc4)[0] == task_table)
    require(edge(spawn, 0xc1) == task_table, 'task vtable')
    poll = single(354, lambda a, b: b'\xba\xe0\x03\0\0' in b and b'\xff\x50\x18' in b
                  and b'\x83\x7c\x24\x18\x04' in b and edge(a, 0xb8) == memcpy)
    join = same((0x2a0acc0, 0x3bb), (0x2a225c0, 0x5e5))
    require(join == JOIN, 'shared join wrapper')
    reader = same((0x29e4c10, 0x9f), (0x2a0acc0, 0x58d))
    drop = single(95, lambda a, b: sha(mask(b, nested['fields'])) == nested['sha256'])
    require(drop != edge(0x2a0acc0, 0x5dd), 'range cleanup is a distinct specialization')
    resumed, failed = got(0x1681e60), got(0x1681e80)
    bases[POLL] = {
        0x21: table, 0x63: label, 0x6f: fmt, 0x7b: literal(b'\xc0\x13 BlockReader::block\0'),
        0x8e: got(0x141e3a0), 0x11c: table, 0x165: task, 0x16f: spawn, 0x190: poll,
        0x1ff: memcpy, 0x257: join, 0x293: memcpy, 0x2b9: free, 0x2e8: memcpy,
        0x309: point, 0x30f: failed, 0x316: point, 0x31c: resumed, 0x323: base,
        0x329: failed, 0x332: base, 0x338: resumed, 0x353: reader, 0x393: drop,
        0x3a8: free, 0x3b7: unwind, 0x3bd: panic, 0x3c3: panic,
    }
    return bases


def predict(a, raw, rels, bases):
    result = bytearray(raw)
    require(len(raw) == SIZES[a] and [o for o, _, _ in rels] == sorted(bases), 'object field set')
    for off, kind, plus in rels:
        require(kind in (2, 4, 9) and raw[off:off+4] == bytes(4), 'RELA field')
        require(plus == (12 if (a, off) == (POLL, 0x11c) else -4), 'RELA addend')
        struct.pack_into('<i', result, off, bases[off] + plus - a - off)
    return bytes(result)
