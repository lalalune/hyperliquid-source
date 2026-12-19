#!/usr/bin/env python3
"""RE-010 #3912: MessagePack bytes of the four #115 ValidatorL1VoteAction rmp-serde serializers, interpreted.

0x50cd9b0, 0x50d0cc0, 0x46d0470 and 0x46cde00 are `<ValidatorL1VoteAction as Serialize>::serialize` for a
`TaggedSerializer` (tag "type", variant "validatorL1Vote") over an rmp-serde `Serializer`; each has one caller, an
`Action` serializer arm (0x4d84400, 0x4d86d80, 0x36b1600, 0x36b3f80). This script reads the pinned ELF as data and
interprets each copy with tools/x86_115.py on ValidatorL1VoteAction values of the D, Q, C, P, G, E and O variants (O
values built by RE-005-node115-outcome-wire/outcomes.py and checked against its signing-writer bytes), with
the rmp-serde struct-map flag off and on. Every function the copy reaches runs from #115 bytes; only jemalloc
(malloc, realloc, sdallocx) and libc memcpy/memmove/memset are served by Python. The binary is never executed.

Checks per run: the result is Ok, the four copies write the same bytes, every block the run allocates except the
output buffer is freed with its exact size, and no payload block is freed. The recorded bytes go to vectors.tsv,
which tests/test_... and the action-wire Rust test compare with `NestedAction::ValidatorL1Vote(..).encode(mode)`.

    python3 verify.py --write    # regenerate vectors.tsv
    python3 verify.py            # recompute, compare with vectors.tsv, run the controls
"""
from __future__ import annotations

import argparse
import collections
import importlib.util
import struct
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / 'tools'))
import x86_115 as X  # noqa: E402

VECTORS = HERE / 'vectors.tsv'
OUTCOMES = HERE.parent / 'RE-005-node115-outcome-wire'
# copy -> (caller, call offset in the caller, writer layout of the rmp-serde Serializer the delegate points to)
COPIES = {
    0x50cd9b0: (0x4d84400, 0x1a1a, 'ref'),
    0x50d0cc0: (0x4d86d80, 0x1a1a, 'own'),
    0x46d0470: (0x36b1600, 0x1a1a, 'ref'),
    0x46cde00: (0x36b3f80, 0x1a1a, 'own'),
}
ALLOCATOR = {  # RELATIVE target -> role (GOT slots 0x64df480 0x64df588 0x64df4a0 0x64df590 0x64df580 0x64df498)
    0x6355830: 'malloc', 0x635A7A0: 'realloc', 0x635DE30: 'sdallocx',
    0x63577F0: 'mallocx', 0x635A790: 'rallocx', 0x141E264: 'alloc_error',
}
SERVED = ('malloc', 'realloc', 'sdallocx')
H = X.HEAP_BASE
OUT, TAGGED, SER, VEC, VALUE, ARENA = H + 0x100, H + 0x200, H + 0x280, H + 0x2E0, H + 0x400, H + 0x200000
# RE-005-node115-outcome-wire builds the O payload as 512 bytes at VALUE and its heap objects at H + 0x100000 + 4096 k.
OK = 0x8000000000000004
NICHE = 0x800000000000000D  # word 0 of a dataless-niche variant: NICHE + jump-table entry
ENTRIES = 'DQCPGOE'
STEP_LIMIT = 2_000_000


class Fail(Exception):
    pass


def need(cond, why):
    if not cond:
        raise Fail(why)


class Heap:
    """Bump allocator that never reuses memory; a free must name a live block and its size."""

    def __init__(self):
        self.calls = collections.Counter()
        self.next, self.live, self.freed = ARENA, {}, []

    def take(self, size):
        need(0 < size <= 0x40000, 'allocation of %#x bytes' % size)
        at = self.next
        self.next += -(-size // 16) * 16 + 16
        need(self.next <= H + X.HEAP_SIZE, 'arena exhausted')
        self.live[at] = size
        return at

    def malloc(self, m):
        self.calls['malloc'] += 1
        m.regs[X.RAX] = self.take(m.regs[X.RDI])

    def realloc(self, m):
        self.calls['realloc'] += 1
        old, size = m.regs[X.RDI], m.regs[X.RSI]
        need(old in self.live, 'realloc of %#x, not live' % old)
        at = self.take(size)
        m.memory.copy(at, old, min(size, self.live.pop(old)))
        m.regs[X.RAX] = at

    def sdallocx(self, m):
        self.calls['sdallocx'] += 1
        at, size, flags = m.regs[X.RDI], m.regs[X.RSI], m.regs[X.RDX] & 0xFFFFFFFF
        need(self.live.get(at) == size and flags == 0, 'sdallocx(%#x, %#x, %#x), live %r' % (at, size, flags, self.live.get(at)))
        del self.live[at]
        self.freed.append(at)


def refuse(role):
    def hook(m):
        raise Fail('unexpected %s call' % role)
    return hook


def memcpy(m):
    m.memory.copy(m.regs[X.RDI], m.regs[X.RSI], m.regs[X.RDX])
    m.regs[X.RAX] = m.regs[X.RDI]


def memset(m):
    m.memory.put_bytes(m.regs[X.RDI], bytes([m.regs[X.RSI] & 0xFF]) * m.regs[X.RDX])
    m.regs[X.RAX] = m.regs[X.RDI]


def machine(img, patches=None):
    m = X.Machine(img, patches)
    m.step_limit = STEP_LIMIT
    m.memory.statics.update(img.relative())
    heap = Heap()
    for target, role in ALLOCATOR.items():
        m.slots[target] = m.calls[target] = getattr(heap, role) if role in SERVED else refuse(role)
    dynsym, dynstr = img.named['.dynsym'], img.named['.dynstr']
    hooks = {b'memcpy': memcpy, b'memmove': memcpy, b'memset': memset}
    found = set()
    for slot, kind, _, sym in img.relocations():
        if kind in (6, 7) and sym:
            at = struct.unpack_from('<I', img.blob, dynsym['offset'] + 24 * sym)[0] + dynstr['offset']
            name = img.blob[at:img.blob.index(b'\0', at)]
            if name in hooks:
                fake = 0xFEED0000 + 8 * len(found)
                m.memory.statics[slot] = fake
                m.slots[fake] = hooks[name]
                found.add(name)
    need(found == set(hooks), 'libc slots %s' % sorted(found))
    m.real = frozenset(img.starts) - set(ALLOCATOR)
    return m, heap


def load_outcomes():
    """RE-005-node115-outcome-wire/outcomes.py: `setup(21, 5, operation, case)` builds a ValidatorL1VoteAction::O value
    (OutcomeDeployOperation at offset 0) and `records.tsv` holds what the signing writer 0x2912e50 wrote for it."""
    saved = sys.modules.pop('verify', None)
    try:
        spec = importlib.util.spec_from_file_location('re005_outcomes', OUTCOMES / 'outcomes.py')
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
    finally:
        sys.modules.pop('verify', None)
        if saved is not None:
            sys.modules['verify'] = saved
    need(module.P == H + 0x100000, 'outcome objects at %#x' % module.P)
    signed = {}
    for line in (OUTCOMES / 'records.tsv').read_text().splitlines()[1:]:
        r = line.split('\t')
        if r[0] == '21' and r[1] == '5':
            signed[(int(r[2]), int(r[3]))] = (r[4], r[5])
    need(len(signed) == 13 * 8, 'outcome records %d' % len(signed))
    return module, signed


def text(img, va, size):
    return bytes(img.blob[img.offset(va):img.offset(va) + size])


def tagged_fields(img, caller, call):
    """The TaggedSerializer the caller builds on its stack before `call`: (rsp offset -> (address, length)).

    Pattern before each copy's call: `lea rax, [rip+d]` (48 8d 05) then `mov [rsp+o], rax` (48 89 44 24 o) and
    `mov qword [rsp+o+8], imm32` (48 c7 44 24 o+8 imm)."""
    at = caller + call - 0x80
    code = text(img, at, 0x80)
    found, pending = {}, None
    i = 0
    while i < len(code) - 4:
        if code[i:i + 3] == b'\x48\x8d\x05':
            pending = at + i + 7 + struct.unpack_from('<i', code, i + 3)[0]
            i += 7
            continue
        if code[i:i + 4] == b'\x48\x89\x44\x24' and pending is not None:
            found[code[i + 4]] = [pending, None]
            pending = None
            i += 5
            continue
        if code[i:i + 4] == b'\x48\xc7\x44\x24' and code[i + 4] - 8 in found:
            found[code[i + 4] - 8][1] = struct.unpack_from('<i', code, i + 5)[0]
            i += 9
            continue
        i += 1
    return {o: (a, n) for o, (a, n) in found.items() if n is not None}


def tagged_strings(img, copy):
    """Decode the four &str of the copy's TaggedSerializer from its caller; require the expected text."""
    caller, call, _ = COPIES[copy]
    need(text(img, caller + call, 1) == b'\xe8', 'no call at %#x' % (caller + call))
    need(caller + call + 5 + struct.unpack('<i', text(img, caller + call + 1, 4))[0] == copy, 'call target')
    fields = tagged_fields(img, caller, call)
    need(len(fields) == 4, 'TaggedSerializer fields %r' % fields)
    base = min(fields)
    need(sorted(o - base for o in fields) == [0, 0x10, 0x20, 0x30], 'field offsets %r' % fields)
    strings = [text(img, *fields[base + k]) for k in (0, 0x10, 0x20, 0x30)]
    need(strings == [b'Action', b'ValidatorL1Vote', b'type', b'validatorL1Vote'], 'strings %r' % strings)
    return [fields[base + k] for k in (0, 0x10, 0x20, 0x30)]


# Arm D (entry 0) of each copy starts by writing the 2-entry map header of the TaggedSerializer:
#   0x50cd9b0+0x4c  mov rbp,[rdx+0x40]; mov r15,[rbp]; mov r12,[r15]   Serializer.wr = &mut Vec  ('ref')
#   0x50d0cc0+0x4c  mov r15,[rdx+0x40]; mov rsi,[r15+0x10]               Serializer.wr = Vec       ('own')
#   0x46cde00+0x4c  the same as 0x50d0cc0                                                      ('own')
#   0x46d0470+0x4d  mov rbp,rdx; mov r15,[rdx+0x40]; ... call 0x3d4f6d0  map header in a callee: the run decides;
#                   the 'own' layout halts there (control), the 'ref' layout completes.
SIZES = {0x50cd9b0: 5208, 0x50d0cc0: 5085, 0x46d0470: 5078, 0x46cde00: 5088}
HEADS = {
    0x50cd9b0: (0x4c, '488b6a40' '4c8b7d00' '4d8b27'),
    0x50d0cc0: (0x4c, '4c8b7a40' '498b7710'),
    0x46cde00: (0x4c, '4c8b7a40' '498b7710'),
    0x46d0470: (0x4d, '4889d5' '4c8b7a40'),
}


def check_heads(img):
    for copy, (at, code) in HEADS.items():
        need(text(img, copy + at, len(code) // 2).hex() == code, 'arm D head of %#x' % copy)
        start, end = img.exact_fde(copy)
        need(end - start == SIZES[copy], 'FDE size of %#x: %d' % (copy, end - start))


def addr(n: int) -> bytes:
    return bytes((n * 37 + k * 11) & 0xFF for k in range(20))


class Run:
    def __init__(self, img, copy, named, layout=None, patches=None):
        self.m, self.heap = machine(img, patches)
        self.img, self.copy, self.named = img, copy, named
        self.layout = layout or COPIES[copy][2]

    def string(self, dst, data: bytes):
        if data:
            p = self.heap.take(len(data))
            self.m.memory.put_bytes(p, data)
            self.m.memory.put_bytes(dst, struct.pack('<3Q', len(data), p, len(data)))
        else:
            self.m.memory.put_bytes(dst, struct.pack('<3Q', 0, 1, 0))

    def value(self, vote):
        """ValidatorL1VoteAction, 0xb0 bytes (RE-015-i3921-info-reply-bytes-115 read the same layout from the JSON copy
        0x2ee2f60): word 0 = NICHE + entry; D: String +8; Q: bool +8, [u8;20] +9; C: String +8, [u8;20] +0x20;
        P, G: String +8, bool +0x20; E: u64 +8, [u8;20] at +0x10, +0x24, +0x38, +0x4c."""
        mem, at = self.m.memory, VALUE
        mem.put_bytes(at, b'\xa5' * 0xB0)
        tag, *f = vote
        if tag == 'O':
            raw, objects = f[0].setup(21, 5, f[1], f[2])
            mem.put_bytes(at, bytes(raw))
            for ptr, data in objects:
                mem.put_bytes(ptr, bytes(data))
            return
        mem.write(at, 8, NICHE + ENTRIES.index(tag))
        if tag == 'D':
            self.string(at + 8, f[0])
        elif tag == 'Q':
            mem.put_bytes(at + 9, f[0])
            mem.write(at + 8, 1, f[1])
        elif tag == 'C':
            self.string(at + 8, f[0])
            mem.put_bytes(at + 0x20, f[1])
        elif tag in 'PG':
            self.string(at + 8, f[0])
            mem.write(at + 0x20, 1, f[1])
        elif tag == 'E':
            mem.write(at + 8, 8, f[0])
            for k, off in enumerate((0x10, 0x24, 0x38, 0x4C)):
                mem.put_bytes(at + off, f[1 + k])
        else:
            raise Fail('variant %r' % tag)

    def go(self, vote, strings):
        mem = self.m.memory
        self.value(vote)
        payload = dict(self.heap.live)
        for k, (a, n) in enumerate(strings):
            mem.write(TAGGED + 0x10 * k, 8, a)
            mem.write(TAGGED + 0x10 * k + 8, 8, n)
        mem.write(TAGGED + 0x40, 8, SER)
        mem.put_bytes(SER, b'\0' * 0x40)
        mem.put_bytes(VEC, struct.pack('<3Q', 0, 1, 0))
        if self.layout == 'ref':
            mem.write(SER, 8, VEC)
            flags = SER + 8
        else:
            mem.put_bytes(SER, struct.pack('<3Q', 0, 1, 0))
            flags = SER + 0x18
        mem.write(flags, 2, 1024)            # depth
        mem.write(flags + 2, 1, 0)           # is_human_readable
        mem.write(flags + 3, 1, self.named)  # is_named
        mem.write(flags + 4, 1, 0)           # BytesMode::Normal
        mem.write(OUT, 8, 0)
        self.m.run(self.copy, {X.RDI: OUT, X.RSI: VALUE, X.RDX: TAGGED})
        result = mem.read(OUT, 8)
        need(result == OK, 'result word %#x' % result)
        cap, ptr, size = struct.unpack('<3Q', mem.bytes_at(VEC if self.layout == 'ref' else SER, 24))
        body = mem.bytes_at(ptr, size) if size else b''
        need(all(self.heap.live.get(a) == s for a, s in payload.items()), 'payload block freed')
        rest = {a: s for a, s in self.heap.live.items() if a not in payload}
        need(rest == ({ptr: cap} if cap else {}), 'blocks left live: %s' % {hex(a): s for a, s in rest.items()})
        return body


def addresses(*ns):
    return [addr(n) for n in ns]


TOKENS = (0, 1, 127, 128, 255, 256, 65535, 65536, 2**32 - 1, 2**32, 2**63, 2**64 - 1)
TEXTS = (b'', b'a', b'x' * 31, b'x' * 32, 'π€'.encode(), b'y' * 255, b'z' * 256, b'w' * 65535, b'v' * 65536)


def votes():
    """ValidatorL1VoteAction values: string lengths at every MessagePack str boundary (fixstr 31/32, str8 255/256,
    str16 65535/65536), both bools, four address patterns, u64 tokens at every uint boundary."""
    out = [('D', t) for t in TEXTS]
    out += [('Q', a, b) for a, b in ((addr(1), 0), (addr(2), 1), (bytes(20), 1), (b'\xff' * 20, 0))]
    out += [('C', t, a) for t, a in ((b'', addr(3)), (b'UBTC', addr(4)), (b'c' * 32, addr(5)))]
    out += [('P', t, b) for t, b in ((b'', 0), (b'0.1', 1), (b'p' * 40, 0))]
    out += [('G', t, b) for t, b in ((b'BTC', 1), (b'', 0), (b'g' * 300, 1))]
    out += [('E', v, *addresses(10 + i, 30 + i, 50 + i, 70 + i)) for i, v in enumerate(TOKENS)]
    return out


def packed(data: bytes) -> str:
    """Hex, with every run of 64 or more equal bytes written as {xx*count}."""
    out, i = [], 0
    while i < len(data):
        j = i
        while j < len(data) and data[j] == data[i]:
            j += 1
        out.append('{%02x*%d}' % (data[i], j - i) if j - i >= 64 else data[i:j].hex())
        i = j
    return ''.join(out)


def columns(vote):
    """TSV fields a, b of one vote (strings and addresses as packed hex, bools 0/1, token decimal)."""
    tag, *f = vote
    if tag == 'D':
        return packed(f[0]), '-'
    if tag == 'C':
        return packed(f[0]), f[1].hex()
    if tag == 'Q':
        return f[0].hex(), str(f[1])
    if tag in 'PG':
        return packed(f[0]), str(f[1])
    if tag == 'O':
        return str(f[1]), str(f[2])
    return str(f[0]), b''.join(f[1:]).hex()


def generate(img, copies=COPIES, patches=None):
    outcomes, signed = load_outcomes()
    operations = [('O', outcomes, operation, case) for operation in range(13) for case in range(8)]
    rows, steps = [], 0
    for named in (0, 1):
        for vote in votes() + operations:
            seen = {}
            for copy in copies:
                run = Run(img, copy, named, patches=patches)
                seen[copy] = run.go(vote, tagged_strings(img, copy))
                steps += run.m.steps
            need(len(set(seen.values())) == 1, 'copies disagree on %s named=%d' % (vote[0], named))
            body = seen[next(iter(copies))]
            if vote[0] == 'O':
                # The signing writer 0x2912e50 wrote the same value: compact (struct-map flag clear) and named (set).
                need(body.hex() == signed[(vote[2], vote[3])][named], 'O %d case %d named=%d differs from the signing writer'
                     % (vote[2], vote[3], named))
            rows.append((vote[0], named, *columns(vote), packed(body)))
    return rows, steps


HEADER = ('vote', 'named', 'a', 'b', 'msgpack')


def tsv(rows):
    return '\t'.join(HEADER) + '\n' + ''.join('\t'.join(map(str, r)) + '\n' for r in rows)


def controls(img, rows):
    """Each control must fail or change the recorded bytes."""
    results = []
    strings = tagged_strings(img, 0x46d0470)
    try:
        Run(img, 0x46d0470, 0, layout='own').go(('D', b'a'), strings)
        results.append(('0x46d0470 with the Serializer owning its Vec', 'completed (not rejected)'))
    except (Fail, X.Halt) as e:
        results.append(('0x46d0470 with the Serializer owning its Vec', 'rejected: %s' % e))
    # The niche base 0x8000000000000004 of the variant selection (movabs r13 at 0x50cd9c4) changed to ...05:
    # every dataless variant moves by one jump-table entry.
    patches = {0x50cd9c4 + 2: 0x05}
    want = {(r[0], r[1], r[2], r[3]): r[4] for r in rows}
    moved = 0
    for vote in (('D', b'a'), ('Q', addr(1), 0), ('E', 300, *addresses(1, 2, 3, 4))):
        try:
            got = Run(img, 0x50cd9b0, 1, patches=patches).go(vote, tagged_strings(img, 0x50cd9b0)).hex()
        except (Fail, X.Halt) as e:
            got = 'rejected'
        ref = Run(img, 0x50cd9b0, 1).go(vote, tagged_strings(img, 0x50cd9b0)).hex()
        moved += got != ref
    results.append(('0x50cd9b0 with niche base 0x8000000000000005 (D, Q, E)', '%d of 3 outputs changed' % moved))
    # The struct-map flag read at Serializer+0xb/+0x1b: with it set, E is a 5-entry map; clear, a 5-element array.
    e = [r for r in rows if r[0] == 'E']
    results.append(('E bytes, struct-map flag clear vs set', 'array 0x95: %d, map 0x85: %d' % (
        sum(r[4][48:50] == '95' for r in e if r[1] == 0), sum(r[4][48:50] == '85' for r in e if r[1] == 1))))
    return results


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--write', action='store_true')
    args = ap.parse_args()
    img = X.load_image()
    check_heads(img)
    for copy in COPIES:
        tagged_strings(img, copy)
    rows, steps = generate(img)
    data = tsv(rows)
    if args.write:
        VECTORS.write_text(data)
    need(VECTORS.read_text() == data, 'vectors.tsv differs from the recomputed bytes')
    print('%d vectors x 2 struct-map settings x %d copies: equal bytes in every copy, %d steps interpreted'
          % (len(rows) // 2, len(COPIES), steps))
    print('O: %d of %d rows equal the RE-005-node115-outcome-wire signing-writer bytes'
          % (sum(r[0] == 'O' for r in rows), 13 * 8 * 2))
    results = controls(img, rows)
    for name, outcome in results:
        print('control:', name, '->', outcome)
    need(results[0][1].startswith('rejected'), 'layout control')
    need(results[1][1] == '3 of 3 outputs changed', 'niche control')
    need(results[2][1] == 'array 0x95: %d, map 0x85: %d' % (len(TOKENS), len(TOKENS)), 'flag control')
    print('OK')


if __name__ == '__main__':
    main()
