#!/usr/bin/env python3
"""RE-010 #3924. Node #115 quantity text for values whose Dragon scale needs nine
or more 32-bit digits.

The quantity helper 0x44a61d0 (`{:.10}` plus the trim rules, see
RE-010-node115-order-cancel-replies) is interpreted with tools/x86_115.py for
binary64 values from 9.263e77 up to f64::MAX. Those values reach the SSE shift
loop of Big32x40::mul_pow2 0x167de30, whose four register forms (movss
xmm, xmm; psrld xmm, xmm; pslld xmm, xmm) the shared decoder refuses. They are
decoded and executed locally here; the shared interpreter is not changed.

Each emulated text must equal Python's correctly rounded '%.10f' with the same
trim rules, the run with the scalar loop forced must give the same texts, the
shared decoder alone must stop at 0x167df48 on exactly the rows that reach the
vector loop, and every corruption control must change a text or stop the run.
The ELF is read as data and interpreted; it is never executed.

    python3 -B research/work-items/RE-010-node115-quantity-text-bignum/verify.py
    python3 -B research/work-items/RE-010-node115-quantity-text-bignum/verify.py --write

The default mode requires quantity-text.tsv to equal the derived table. MIT.
"""
import argparse
import collections
import hashlib
import json
import struct
import sys
from pathlib import Path

import capstone

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / 'tools'))
import x86_115 as X  # noqa: E402

PIN = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
BINARY = ROOT / 'artifacts' / 'node' / '115' / 'hl-node'
FDES = {  # start -> (exclusive end, role); RE-002 source matches name the std ones
    0x44a61d0: (0x44a6312, 'quantity helper'),
    0x167bc20: (0x167c039, 'float_to_decimal_common_exact (RE-002-node115-binary64-exact-format-source)'),
    0x167de30: (0x167e026, 'Big32x40::mul_pow2 (RE-002-node115-big32-shift-source)'),
    0x1683960: (0x16848e3, 'exact fallback called by 0x167bc20 through slot 0x64e1e80'),
    0x1685bd0: (0x1686057, 'Dragon scaling body (RE-002-node115-dragon-powers-source)'),
}
MUL_POW2 = 0x167de30
# The six instructions of 0x167de30 that tools/x86_115.py refuses: bytes, capstone text.
LOCAL_SITES = {
    0x167df48: ('f30f10cb', 'movss xmm1, xmm3'),
    0x167df4c: ('f30f10c2', 'movss xmm0, xmm2'),
    0x167df6b: ('660fd2e1', 'psrld xmm4, xmm1'),
    0x167df6f: ('660ff2e8', 'pslld xmm5, xmm0'),
    0x167df73: ('660fd2d1', 'psrld xmm2, xmm1'),
    0x167df7b: ('660ff2d8', 'pslld xmm3, xmm0'),
}
LOCAL_FORMS = {(0xF3, 0x10): 'movss_xx', (0x66, 0xD2): 'psrld_xx', (0x66, 0xF2): 'pslld_xx'}
LOOP = [  # mul_pow2: gate, vector loop and scalar tail
    (0x167df11, 'dec rsi'), (0x167df14, 'cmp rsi, 8'), (0x167df18, 'jb 0x167dfa0'),
    (0x167df25, 'movd xmm2, r14d'), (0x167df2a, 'movd xmm3, eax'),
    (0x167df42, 'xorps xmm0, xmm0'), (0x167df45, 'xorps xmm1, xmm1'),
    (0x167df50, 'movdqu xmm2, xmmword ptr [r10 + r11*4 - 0x14]'),
    (0x167df77, 'por xmm5, xmm4'), (0x167df7f, 'por xmm3, xmm2'),
    (0x167df83, 'movdqu xmmword ptr [r10 + r11*4], xmm5'),
    (0x167df89, 'movdqu xmmword ptr [r10 + r11*4 - 0x10], xmm3'),
    (0x167df90, 'add r11, -8'), (0x167df97, 'jne 0x167df50'),
    (0x167dfa0, 'mov esi, dword ptr [rbx + rdi*4 - 8]'), (0x167dfac, 'shl r9d, cl'), (0x167dfb1, 'shr esi, cl'),
    (0x167dfc0, 'jb 0x167dfa0'),
]
LOOP_BODY, GATE = 0x167df50, 0x167df18
SCALAR_FORCED = {GATE + i: b for i, b in enumerate(bytes.fromhex('e98300000090'))}  # jmp 0x167dfa0; nop
# Return address -> (call instruction, caller FDE) of every call into mul_pow2 that
# the runs reach. All go through slot 0x64e1eb8, directly or through r14.
SLOT_MUL_POW2, SLOT_FALLBACK, R14_LOAD = 0x64e1eb8, 0x64e1e80, 0x1683eaf
CALL_SITES = {
    0x1683ac1: (0x1683abb, 0x1683960), 0x1683ec1: (0x1683ebe, 0x1683960), 0x1683ee5: (0x1683ee2, 0x1683960),
    0x1683f09: (0x1683f06, 0x1683960), 0x1685dc3: (0x1685dbd, 0x1685bd0),
}
HELPER, HELPER_CALL, FORMAT_SLOT, FORMAT = 0x44a61d0, 0x44a6207, 0x64df6e8, 0x141e3a0
DISPLAY_SLOT, DISPLAY = 0x64e0a78, 0x1688740
TEMPLATE, TEMPLATE_BYTES = 0x459898, bytes.fromhex('c5200000700a0000')
ALLOCATOR = {  # slot -> (RELATIVE target, role); roles as in RE-010-node115-order-cancel-replies
    0x64df480: (0x6355830, 'malloc'),
    0x64df588: (0x635a7a0, 'realloc'),
    0x64df4a0: (0x635de30, 'sdallocx'),
    0x64df590: (0x63577f0, 'mallocx'),
    0x64df580: (0x635a790, 'rallocx'),
    0x64df498: (0x141e264, 'alloc_error'),
}
SERVED = ('malloc', 'realloc', 'sdallocx')
H = X.HEAP_BASE
OUT, ARENA = H + 0x100, H + 0x1000
STEP_LIMIT = 5_000_000
POW2_259 = 0x5020000000000000


class Fail(Exception):
    pass


def need(value, why):
    if not value:
        raise Fail(why)


def as_float(bits):
    return struct.unpack('<d', struct.pack('<Q', bits))[0]


def as_bits(value):
    return struct.unpack('<Q', struct.pack('<d', value))[0]


def rows():
    """(name, bit pattern) of every vector, in table order."""
    out = [('pow2-259', POW2_259), ('pow2-259+ulp', POW2_259 + 1), ('1e77', as_bits(1e77)),
           ('9e77', as_bits(9e77)), ('9.3e77', as_bits(9.3e77))]
    out += [('1e%d' % k, as_bits(float('1e%d' % k))) for k in range(78, 309)]
    out += [('pow2-%d' % k, as_bits(2.0 ** k)) for k in range(260, 1024, 16)] + [('pow2-1023', as_bits(2.0 ** 1023))]
    for k in range(24):  # mantissa and exponent from SHA-256, exponents 2^259 .. 2^1023
        h = hashlib.sha256(b'RE-010 quantity %d' % k).digest()
        exponent = 0x502 + int.from_bytes(h[8:10], 'little') % (0x7fe - 0x502 + 1)
        out.append(('hash-%02d' % k, exponent << 52 | int.from_bytes(h[:8], 'little') & (1 << 52) - 1))
    out += [('max', 0x7fefffffffffffff), ('max-ulp', 0x7feffffffffffffe)]
    out += [('-' + name, bits | 1 << 63) for name, bits in (('1e78', as_bits(1e78)), ('pow2-259+ulp', POW2_259 + 1),
                                                           ('1e300', as_bits(1e300)), ('max', 0x7fefffffffffffff))]
    need(len({b for _, b in out}) == len(out), 'duplicate vector')
    return out


CONTROL_ROWS = ('pow2-259+ulp', '1e78', '1e111', '1e117', '1e126', '1e133', '1e150', '1e159', '1e200', '1e255',
                '1e300', '1e308', 'pow2-1023', 'hash-00', 'max', '-max')


def oracle(bits):
    """Python's correctly rounded fixed formatting with the helper's trim rules."""
    text = '%.10f' % as_float(bits)
    while text.endswith('0') and not text.endswith('.0'):
        text = text[:-1]
    return '0.0' if text == '-0.0' else text


# --- static evidence -------------------------------------------------------

MD = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)


def sweep(img, start, end):
    out, at = {}, start
    blob = bytes(img.blob[img.offset(start):img.offset(end)])
    for ins in MD.disasm(blob, start):
        need(ins.address == at, 'decode gap at %#x' % at)
        out[at] = (bytes(ins.bytes).hex(), ('%s %s' % (ins.mnemonic, ins.op_str)).strip())
        at += ins.size
    need(at == end, 'sweep of %#x stops at %#x' % (start, at))
    return out


def static_facts(img):
    facts = {}
    for start, (end, role) in FDES.items():
        need(img.exact_fde(start) == (start, end), 'FDE of %s is not %#x..%#x' % (role, start, end))
    body = sweep(img, MUL_POW2, FDES[MUL_POW2][0])
    for va, (code, text) in LOCAL_SITES.items():
        need(body.get(va) == (code, text), 'local site %#x is %s' % (va, body.get(va)))
    for va, text in LOOP:
        need(body.get(va, (None, None))[1] == text, 'mul_pow2 at %#x is %s' % (va, body.get(va)))
    refused = {}
    for va in body:
        try:
            X.decode(lambda at, count: img.blob[img.offset(at):img.offset(at) + count], va)
        except X.EvidenceError as e:
            refused[va] = str(e)
    need(set(refused) == set(LOCAL_SITES), 'shared decoder refuses %s' % sorted(map(hex, refused)))
    facts['shared_decoder_refusals'] = {'%#x' % va: why for va, why in sorted(refused.items())}
    rel = img.relative()
    need(rel.get(SLOT_MUL_POW2) == MUL_POW2 and rel.get(SLOT_FALLBACK) == 0x1683960, 'mul_pow2 and fallback slots')

    def via(at, row, slot):
        return row[1] == 'call qword ptr [rip + %#x]' % (slot - at - len(row[0]) // 2)
    exact = sweep(img, 0x167bc20, FDES[0x167bc20][0])
    need(sum(via(at, row, SLOT_FALLBACK) for at, row in exact.items()) == 1, '0x167bc20 calls the fallback once')
    for ret, (site, caller) in CALL_SITES.items():
        body_ = sweep(img, caller, FDES[caller][0])
        row = body_.get(site)
        need(row is not None and site + len(row[0]) // 2 == ret, 'call at %#x returns to %#x' % (site, ret))
        if row[1] == 'call r14':
            load = body_.get(R14_LOAD)
            need(load and load[1] == 'mov r14, qword ptr [rip + %#x]' % (SLOT_MUL_POW2 - R14_LOAD - 7)
                 and R14_LOAD < site <= 0x1683f06, 'r14 load for %#x' % site)
            between = [r[1] for at, r in body_.items() if R14_LOAD < at <= 0x1683f06 and 'r14' in r[1]]
            need(between == ['call r14'] * 3, 'r14 between its load and the calls: %s' % between)
        else:
            need(via(site, row, SLOT_MUL_POW2), 'call at %#x is %s' % (site, row))
    helper = sweep(img, HELPER, FDES[HELPER][0])
    need(helper.get(HELPER_CALL, (None, ''))[1] == 'call qword ptr [rip + %#x]' % (FORMAT_SLOT - HELPER_CALL - 6),
         'helper format call')
    need(helper.get(0x44a61da, (None, ''))[1] == 'movsd qword ptr [rsp + 0x20], xmm0', 'helper takes xmm0')
    need(rel.get(FORMAT_SLOT) == FORMAT and rel.get(DISPLAY_SLOT) == DISPLAY, 'format and Display slots')
    need(bytes(img.blob[img.offset(TEMPLATE):img.offset(TEMPLATE) + 8]) == TEMPLATE_BYTES, 'template bytes')
    for slot, (target, role) in ALLOCATOR.items():
        need(rel.get(slot) == target, 'allocator slot %#x (%s)' % (slot, role))
    facts['fdes'] = {'%#x' % s: '%#x %s' % (e, r) for s, (e, r) in FDES.items()}
    facts['calls_into_mul_pow2'] = {'%#x' % site: 'returns to %#x in %#x' % (ret, caller)
                                    for ret, (site, caller) in CALL_SITES.items()}
    return facts


# --- emulation -------------------------------------------------------------

SHARED_DECODE = X.decode


def local_decode(read, va):
    """The shared decoder, plus the three refused register forms, with no REX prefix."""
    try:
        return SHARED_DECODE(read, va)
    except X.EvidenceError:
        raw = bytes(read(va, 16))
    op = LOCAL_FORMS.get((raw[0], raw[2])) if raw[1] == 0x0F else None
    if op is None or raw[3] >> 6 != 3:
        raise X.EvidenceError('undecodable form at %#x: %s' % (va, raw[:6].hex()))
    return X.Insn(va, 4, op, ('x', raw[3] >> 3 & 7), ('x', raw[3] & 7), 16)


class LocalMachine(X.Machine):
    """x86_115.Machine with the three local forms. A variant name selects a
    deliberately wrong semantics for the controls."""

    variant = None

    def step(self, row):
        if row.va == LOOP_BODY:
            self.rounds += 1
        elif row.va == MUL_POW2:
            self.entries.append((self.memory.read(self.regs[X.RSP], 8),
                                 self.memory.read(self.regs[X.RDI] + 0xa0, 8), self.regs[X.RSI]))
        if row.op in ('movss_xx', 'psrld_xx', 'pslld_xx'):
            self.local.add(row.va)
        return super().step(row)

    def step_vector(self, row, op):
        a, b = row.a[1], row.b[1]
        if op == 'movss_xx':  # low dword from the source, upper 96 bits kept
            low = self.xmm[b] >> 32 if self.variant == 'movss reads dword 1' else self.xmm[b]
            self.xmm[a] = (self.xmm[a] & ~0xFFFFFFFF) | (low & 0xFFFFFFFF)
            return
        if op in ('psrld_xx', 'pslld_xx'):  # four dwords, count from the low quadword
            count = self.xmm[b] & X.MASK[8]
            if self.variant == 'count masked to 4 bits':
                count &= 15
            left = (op == 'pslld_xx') != (self.variant == 'shift directions swapped')
            value, lanes = self.xmm[a], 0
            for shift in (0, 32, 64, 96):
                lane = value >> shift & 0xFFFFFFFF
                lane = 0 if count > 31 else (lane << count & 0xFFFFFFFF if left else lane >> count)
                lanes |= lane << shift
            self.xmm[a] = lanes
            return
        super().step_vector(row, op)


class Heap:
    """Bump allocator: never reuses memory; a free must name a live block with its size."""

    def __init__(self):
        self.calls = collections.Counter()
        self.reset()

    def reset(self):
        self.next, self.live = ARENA, {}

    def take(self, size):
        need(0 < size <= 0x10000, 'allocation of %#x bytes' % size)
        at = self.next
        self.next += -(-size // 16) * 16 + 16
        need(self.next <= H + X.HEAP_SIZE, 'allocator arena exhausted')
        self.live[at] = size
        return at

    def malloc(self, m):
        self.calls['malloc'] += 1
        m.regs[X.RAX] = self.take(m.regs[X.RDI])

    def realloc(self, m):
        self.calls['realloc'] += 1
        old, size = m.regs[X.RDI], m.regs[X.RSI]
        need(old in self.live, 'realloc of %#x, which is not a live block' % old)
        at = self.take(size)
        m.memory.copy(at, old, min(size, self.live.pop(old)))
        m.regs[X.RAX] = at

    def sdallocx(self, m):
        self.calls['sdallocx'] += 1
        at, size, flags = m.regs[X.RDI], m.regs[X.RSI], m.regs[X.RDX] & 0xffffffff
        need(self.live.get(at) == size and flags == 0, 'sdallocx(%#x, %#x, %#x)' % (at, size, flags))
        del self.live[at]


def refuse(role):
    def hook(m):
        raise Fail('unexpected %s call' % role)
    return hook


def memcpy(m):
    m.memory.copy(m.regs[X.RDI], m.regs[X.RSI], m.regs[X.RDX])
    m.regs[X.RAX] = m.regs[X.RDI]


def memset(m):
    m.memory.put_bytes(m.regs[X.RDI], bytes([m.regs[X.RSI] & 0xff]) * m.regs[X.RDX])
    m.regs[X.RAX] = m.regs[X.RDI]


def machine(img, patches=None, variant=None):
    m = LocalMachine(img, patches)
    m.variant = variant
    m.step_limit = STEP_LIMIT
    m.memory.statics.update(img.relative())
    heap = Heap()
    replaced = set()
    for slot, (target, role) in ALLOCATOR.items():
        m.slots[target] = m.calls[target] = getattr(heap, role) if role in SERVED else refuse(role)
        replaced.add(target)
    dynsym, dynstr = img.named['.dynsym'], img.named['.dynstr']
    hooks = {b'memcpy': memcpy, b'memmove': memcpy, b'memset': memset}
    found = set()
    for slot, kind, _, sym in img.relocations():
        if kind in (6, 7) and sym:
            name = struct.unpack_from('<I', img.blob, dynsym['offset'] + 24 * sym)[0] + dynstr['offset']
            name = img.blob[name:img.blob.index(b'\0', name)]
            if name in hooks:
                fake = 0xFEED0000 + 8 * len(found)
                m.memory.statics[slot] = fake
                m.slots[fake] = hooks[name]
                found.add(name)
    need(found == set(hooks), 'libc slots %s' % sorted(found))
    m.real = frozenset(img.starts) - replaced
    return m, heap


def run_one(m, heap, bits):
    """Text of 0x44a61d0 for one bit pattern; the returned String must be the only live block."""
    m.memory.reset()
    heap.reset()
    m.rounds, m.entries, m.local = 0, [], set()
    m.xmm[0] = bits
    try:
        rax = m.run(HELPER, {X.RDI: OUT})
    except (X.Halt, X.EvidenceError, X.Panicked) as e:
        raise Fail('emulation of %016x stopped: %s' % (bits, e))
    need(rax == OUT, 'helper returned %#x' % rax)
    cap, ptr, length = struct.unpack('<3Q', m.memory.bytes_at(OUT, 24))
    need(heap.live == {ptr: cap} and 0 < length <= cap, 'helper of %016x leaves %s' % (bits, heap.live))
    return m.memory.bytes_at(ptr, length).decode()


def emulate(img, vectors, patches=None, variant=None, local=True):
    m, heap = machine(img, patches, variant)
    X.decode = local_decode if local else SHARED_DECODE
    out = []
    try:
        for name, bits in vectors:
            try:
                text = run_one(m, heap, bits)
            except Fail as e:
                out.append((name, bits, None, str(e), [], set()))
                continue
            out.append((name, bits, m.rounds, text, list(m.entries), set(m.local)))
    finally:
        X.decode = SHARED_DECODE
    return out, dict(sorted(heap.calls.items())), m.steps


def table(results):
    return 'name\tbits\trounds\ttext\n' + ''.join('%s\t%016x\t%d\t%s\n' % (n, b, r, t) for n, b, r, t, _, _ in results)


def derive(img):
    facts = static_facts(img)
    vectors = rows()
    results, calls, steps = emulate(img, vectors)
    loop_rows, shifts, sizes, callers, gated, first = 0, set(), set(), collections.Counter(), collections.Counter(), {}
    for name, bits, rounds, text, entries, local in results:
        need(rounds is not None, text)
        need(text == oracle(bits), '%s: emulated %s differs from the oracle' % (name, text[:40]))
        need(local == (set(LOCAL_SITES) if rounds else set()), '%s: local sites %s' % (name, sorted(map(hex, local))))
        expected_rounds = 0
        for site, size, shift in entries:
            need(site in CALL_SITES, '%s: mul_pow2 returns to %#x' % (name, site))
            call = CALL_SITES[site][0]
            callers[call] += 1
            # The gate: at least nine digits before the shift and a nonzero bit count.
            if size >= 9 and shift & 31:
                shifts.add(shift & 31)
                sizes.add(size)
                gated[call] += 1
                expected_rounds += (size - 1) // 8
                first.setdefault(call, name)
        need(rounds == expected_rounds, '%s: %d vector rounds, the gate predicts %d' % (name, rounds, expected_rounds))
        loop_rows += rounds > 0
    by_name = {n: r for n, _, r, _, _, _ in results}
    need(by_name['pow2-259'] == 0 and by_name['9e77'] == 0 and by_name['1e77'] == 0, 'rows below the boundary')
    need(by_name['pow2-259+ulp'] > 0 and by_name['9.3e77'] > 0, 'rows at the boundary')
    need(loop_rows == len(results) - 3, 'rows that reach the vector loop: %d' % loop_rows)
    entries = {n: e for n, _, _, _, e, _ in results}
    facts['boundary_mul_pow10_shift'] = {n: [s for site, _, s in entries[n] if site == 0x1685dc3]
                                         for n in ('pow2-259', 'pow2-259+ulp')}
    facts['vectors'] = '%d rows, %d reach the vector loop, %d rounds in all' % (
        len(results), loop_rows, sum(r for _, _, r, _, _, _ in results))
    facts['vector_loop_bit_counts'] = '%d of 31: %s' % (len(shifts), sorted(shifts))
    facts['vector_loop_bignum_sizes'] = '%d..%d (32-bit digits)' % (min(sizes), max(sizes))
    facts['mul_pow2_calls_by_site'] = {'%#x' % k: v for k, v in sorted(callers.items())}
    facts['vector_calls_by_site'] = {'%#x' % k: '%d, first at %s' % (v, first[k]) for k, v in sorted(gated.items())}
    facts['allocator_calls'] = calls
    facts['emulated_steps'] = steps
    facts['oracle'] = "all %d texts equal Python '%%.10f' with the trim rules" % len(results)
    return facts, results


def checks(img, results):
    """Consistency runs that must agree and corruption controls that must not."""
    expected = {n: (r, t) for n, _, r, t, _, _ in results}
    log = []
    scalar, _, _ = emulate(img, [(n, b) for n, b, _, _, _, _ in results], patches=SCALAR_FORCED)
    need(all(t == expected[n][1] and r == 0 for n, _, r, t, _, _ in scalar), 'forced scalar loop changes a text')
    log.append(('consistency scalar loop forced at %#x' % GATE, 'all %d texts equal, 0 vector rounds' % len(scalar)))
    shared, _, _ = emulate(img, [(n, b) for n, b, _, _, _, _ in results], local=False)
    stops = [n for n, _, r, t, _, _ in shared if r is None]
    need(all('movss between registers at 0x167df48' in t for n, _, r, t, _, _ in shared if r is None)
         and set(stops) == {n for n, (r, _) in expected.items() if r}
         and all(t == expected[n][1] for n, _, r, t, _, _ in shared if r is not None),
         'shared decoder runs')
    log.append(('consistency shared decoder only', '%d rows stop at 0x167df48, %d equal' % (
        len(stops), len(shared) - len(stops))))
    subset = [(n, b) for n, b, _, _, _, _ in results if n in CONTROL_ROWS]
    need(len(subset) == len(CONTROL_ROWS), 'control rows')
    controls = [
        ('movss xmm1, xmm2 at 0x167df48', {0x167df4b: 0xca}, None),
        ('psrld xmm4, xmm0 at 0x167df6b', {0x167df6e: 0xe0}, None),
        ('pslld xmm3, xmm1 at 0x167df7b', {0x167df7e: 0xd9}, None),
        ('local movss reads dword 1', None, 'movss reads dword 1'),
        ('local shift directions swapped', None, 'shift directions swapped'),
        ('local count masked to 4 bits', None, 'count masked to 4 bits'),
    ]
    for name, patches, variant in controls:
        got, _, _ = emulate(img, subset, patches=patches, variant=variant)
        changed = [n for n, _, r, t, _, _ in got if r is None or t != expected[n][1]]
        log.append(('control ' + name, 'rejected: %d of %d rows differ or stop' % (len(changed), len(got))
                    if changed else 'ACCEPTED'))
    return log


def main():
    ap = argparse.ArgumentParser(description=__doc__.split('\n')[0])
    ap.add_argument('--write', action='store_true')
    args = ap.parse_args()
    data = BINARY.read_bytes()
    need(hashlib.sha256(data).hexdigest() == PIN, 'input is not node #115')
    img = X.Image(data)
    facts, results = derive(img)
    text = table(results)
    path = HERE / 'quantity-text.tsv'
    if args.write:
        path.write_text(text)
    need(path.read_text() == text, 'quantity-text.tsv differs from the derived table')
    log = ['input %s %s' % (BINARY.relative_to(ROOT), PIN)]
    log += ['%s: %s' % (k, json.dumps(v, sort_keys=True)) for k, v in sorted(facts.items())]
    ctl = checks(img, results)
    log += ['%-52s %s' % row for row in ctl]
    accepted = [n for n, r in ctl if r == 'ACCEPTED']
    log.append('controls %d rejected %d accepted' % (sum(n.startswith('control ') for n, _ in ctl) - len(accepted),
                                                    len(accepted)))
    print('\n'.join(log))
    if accepted:
        raise SystemExit('corruption accepted: %s' % accepted)


if __name__ == '__main__':
    main()
