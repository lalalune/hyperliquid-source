"""Synthetic instruction-level fixtures for the three create-sub-account bodies.

The same Python machine visits two separate byte strings. External calls have
explicit input checks and supplied results. Never call into the executable.
"""

import hashlib
import struct
from dataclasses import dataclass, replace

import x86_115 as x
from byte_progress import require

OUT, ARG, NAME, OWNER, STATE = [x.HEAP_BASE + k for k in (0x100, 0x200, 0x300, 0x400, 0x1000)]
CLONE, USERS, FEES, CHILDREN, ROWS, FEEROW, USERROW, HOLDROW, FOUND = [
    x.HEAP_BASE + k for k in (0x6000, 0x6200, 0x6500, 0x6900, 0x6a00, 0x7000, 0x7200, 0x7400, 0x7600)
]
EXC = x.HEAP_BASE + 0x7800
MAX = (1 << 64) - 1
U, K, CHILD, A, B = (bytes(range(i, i + 20)) for i in (11, 44, 88, 116, 180))
CLOCK = struct.pack('<III', 123456, 54, 98765)
NOW = struct.pack('<III', 765432, 987, 12345)
DESC = bytes(range(24))
CONTEXT = bytes(range(132, 164))
FEE = struct.pack('<13dI4xd', *[k + 0.125 for k in range(13)], 31, 0.25)
POISON = bytes([x.STACK_MARK])
VOL = (20_000_000, 9_000_000, 11_000_000)
R = [x.RDI, x.RSI, x.RDX, x.RCX, x.R8, x.R9]


def words(*values):
    return struct.pack('<' + 'Q' * len(values), *values)


def vec(ptr, size):
    return words(size, ptr if size else 1, size)


def edit(data, pos, new):
    return data[:pos] + new + data[pos + len(new):]


def error(tag):
    # A distinct pattern exercises every copied byte, including unconstrained
    # padding. Semantic error fixtures care only about tag and valid payloads.
    return struct.pack('<H', tag) + bytes((k * 37 + 19) % 256 for k in range(110))


@dataclass(frozen=True)
class Example:
    label: str
    data: bytes = b'strat'
    count: int = 0
    collision: bool = False
    miss_at: int = 0
    key_error: int = 0
    row_error: int = 0
    left: bytes = FEE
    right: bytes = FEE
    different: bool = False
    fee_hit: bool = False
    user_hit: bool = False
    mark: int = 1
    journal: bool = False
    volumes: tuple = VOL
    missing: bool = False
    no_memory: bool = False
    raise_at: str = ''


def examples(copy):
    yield Example('first', missing=True, volumes=(10_000_000,))
    yield Example('empty-vec', volumes=(10_000_000,), mark=0)
    yield Example('empty-both', volumes=(10_000_000,), data=b'')
    yield Example('key-error', key_error=344)
    yield Example('single-hit', count=1, collision=True)
    yield Example('index-hit', count=5, collision=True)
    for j in range(20):
        yield Example(f'single-miss-{j}', count=1, miss_at=j)
    yield Example('indexed-absent', count=4, journal=True)
    yield Example('allocation-failed', no_memory=True)
    for code in (229, 230, 231, 236, 344):
        yield Example(f'append-error-{code}', row_error=code, volumes=(9_999_999,))
    for n in (0, 1, 16, 17, 100, 101):
        yield Example(f'name-{n}', data=b'n' * n, mark=2, journal=True)
    yield Example('saturation', volumes=(MAX - 1, 2, 1), data='銀'.encode())
    yield Example('exact-maximum', volumes=(MAX - 4, 2, 2))
    yield Example('absent', left=edit(FEE, 104, bytes(4)), right=edit(FEE, 40, bytes(72)))
    yield Example('left-none', left=edit(FEE, 104, bytes(4)), different=True)
    yield Example('right-none', right=edit(FEE, 104, bytes(4)), different=True)
    yield Example('different-count', right=edit(FEE, 104, struct.pack('<I', 25)), different=True)
    yield Example('signed-zero', left=edit(FEE, 0, struct.pack('<d', -0.0)), right=edit(FEE, 0, bytes(8)))
    for pos in [*range(0, 104, 8), 112]:
        for kind, value in [('nan', float('nan')), ('different', -3.25)]:
            yield Example(f'{kind}-{pos}', right=edit(FEE, pos, struct.pack('<d', value)), different=True)
    rich = Example('all-hits', count=2, fee_hit=True, user_hit=True, right=edit(FEE, 0, bytes(8)), different=True)
    yield rich
    yield replace(rich, label='owned-event', journal=True)
    yield replace(rich, label='no-label', data=b'', mark=0)
    yield replace(rich, label='no-context', mark=0, journal=True)
    for role in ['get_policy', 'get_policy#2', 'hash#2', 'find_policy', 'settings',
                 'hash#3', 'find_user#2', 'profile', 'holdings', 'context',
                 'holding_key_h' if copy == 'central' else 'holding_key']:
        yield replace(rich, label='cleanup-' + role, raise_at=role)
    yield replace(rich, label='cleanup-empty', raise_at='get_policy', data=b'')
    if copy == 'central':
        yield replace(rich, label='cleanup-hold-hash', raise_at='hash#4')
    if copy == 'recording':
        yield replace(rich, label='cleanup-clock', journal=True, raise_at='now')


class Stopped(Exception):
    """A modeled non-returning helper or a cleanup resuming its caller."""


class Program:
    def offset(self, va):
        raise x.EvidenceError(f'unexpected static access {va:#x}')


class Probe(x.Machine):
    def __init__(self, copy, start, code, bindings, sites):
        super().__init__(Program())
        self.copy, self.start, self.code, self.sites = copy, start, code, sites
        self.shift = 0xb70 if copy == 'recording' else 0
        self.tracker = STATE + self.shift + 0x3c58
        self.fees = STATE + self.shift + 0x7d8
        self.maps = {'fees': self.fees + 0xb0, 'users': STATE + self.shift + 0x968, 'holding': STATE + 0x3f0}
        self.usage = set()
        self.edges = set()
        self.hits = set()
        self.branches = set()
        for role, kind, dest in bindings:
            def hook(machine, name=role):
                machine.boundary(name)
            if kind == 4:
                self.calls[dest] = hook
            elif kind == 9:
                # The GOT slot is known. Use it as a unique token for its stub.
                self.memory.statics[dest] = dest
                self.slots[dest] = hook

    def read_code(self, va, count):
        rel = va - self.start
        require(0 <= rel < len(self.code), 'control left handler')
        return self.code[rel:rel + count]

    def step(self, row):
        self.pc = row.va - self.start
        self.redirect = None
        next_pc = super().step(row)
        if self.redirect is not None:
            return self.redirect
        if row.op == 'jcc':
            self.edges.add((self.pc, next_pc - self.start))
            self.branches.add(self.pc)
        return next_pc

    def seed(self, group):
        return (self.maps[group] ^ 0x1234, self.maps[group] ^ 0x9876)

    def fingerprint(self, group):
        return 0x1122334400000000 + self.maps[group]

    def entry(self, group, hit):
        table = self.maps[group]
        h = self.fingerprint(group)
        if hit:
            return words(0, table, FOUND, table + 24, h)
        return words(table + 24, table, h) + CHILD

    def boundary(self, role):
        e, mem = self.example, self.memory
        b, rd = mem.bytes_at, mem.read
        di, si, dx, cx, r8, r9 = [self.regs[k] for k in R]
        self.trace.append(role)
        self.usage.add((self.pc, role))
        nth = self.trace.count(role)
        event = role if nth == 1 else f'{role}#{nth}'
        if e.raise_at == event:
            # A callee raising at this point would return into the handler's
            # LSDA-selected landing pad. Inject only the exception and PC.
            landing, = [lp for a, size, lp, flags in self.sites if a <= self.pc < a + size and not flags]
            require(landing != 0, 'expected cleanup entry')
            self.hits.add(landing)
            self.redirect = self.start + landing
            self.regs[x.RAX] = EXC
            return

        def check(cond):
            require(cond, f'{self.copy} {e.label} +{self.pc:#x} {event} ABI')

        if role == 'derive_key':
            check(si == self.tracker and b(dx, 20) == U and b(cx, 12) == CLOCK)
            mem.put_bytes(di, error(e.key_error) if e.key_error else b'\xa2\x01' + K)
        elif role == 'children':
            check(di == self.tracker and b(si, 20) == U)
            self.regs[x.RAX] = 0 if e.missing else CHILDREN
        elif role == 'sum':
            check(si == 0 and dx == STATE and rd(di, 8) == 1)
            check(rd(di + 8, 8) == (0 if e.missing else CHILDREN))
            check(rd(di + 16, 8) == rd(di + 32, 8) == 0 and b(di + 48, 21) == b'\x01' + U)
            self.regs[x.RAX] = min(MAX, sum(e.volumes))
        elif role == 'volumes':
            check(di == STATE and b(si, 20) == (U, A, B)[nth - 1])
            self.regs[x.RAX] = e.volumes[nth - 1]
            self.regs[x.RDX] = 7777
            self.keep_rdx = True
        elif role == 'overflow':
            check(di & 0xff == 0 and si == 0x6443cd8)
        elif role == '_rjem_malloc':
            check(di == len(e.data) > 0)
            self.regs[x.RAX] = 0 if e.no_memory else CLONE
        elif role == 'handle_error':
            check(e.no_memory and di == 1 and si == len(e.data))
            raise Stopped('allocation')
        elif role == 'memcpy':
            check((di, si, dx) == (CLONE, NAME, len(e.data)))
            mem.copy(di, si, dx)
            self.regs[x.RAX] = di
        elif role == 'append':
            check(si == self.tracker and b(dx, 20) == U and b(cx, 24) == self.label)
            check(r8 == min(MAX, sum(e.volumes)) and b(r9, 12) == CLOCK)
            check(b(CLONE, len(e.data)) == e.data)
            mem.put_bytes(di, error(e.row_error) if e.row_error else words(418) + self.label + CHILD + U)
        elif role == 'get_policy':
            check(si == self.fees and b(dx, 20) == (U if nth == 1 else CHILD))
            mem.put_bytes(di, e.left if nth == 1 else e.right)
        elif role == 'hash':
            group, = [g for g in self.maps if self.seed(g) == (di, si)]
            check(b(dx, 20) == (K if 'children' not in self.trace else CHILD))
            self.regs[x.RAX] = self.fingerprint(group)
        elif role in ('find_user', 'find_policy'):
            group = 'fees' if role == 'find_policy' else 'users'
            query = 'children' not in self.trace
            table = self.maps[group]
            check(di == table + 24 and si == self.fingerprint(group))
            check(b(rd(dx, 8), 20) == (K if query else CHILD) and b(dx + 8, 16) == b(table + 8, 16))
            hit = e.collision if query else e.fee_hit if group == 'fees' else e.user_hit
            self.regs[x.RAX] = FOUND if hit else 0
        elif role in ('profile', 'settings'):
            entry = self.entry('users', e.user_hit) if role == 'profile' else self.entry('fees', e.fee_hit)
            check(b(di, len(entry)) == entry)
            self.regs[x.RAX] = USERROW if role == 'profile' else FEEROW
        elif role in ('holding_key', 'holding_key_h'):
            check(si == self.maps['holding'] and b(cx if role == 'holding_key_h' else dx, 20) == CHILD)
            check(role == 'holding_key' or dx == self.fingerprint('holding'))
            mem.put_bytes(di, self.entry('holding', False))
        elif role == 'holdings':
            check(b(di, 44) == self.entry('holding', False))
            self.regs[x.RAX] = HOLDROW
        elif role == 'context':
            check((si & 255, dx, cx, r8) == (0x32, 0x11223344, 0x55443322, 0))
            mem.put_bytes(di, CONTEXT)
        elif role == 'now':
            mem.put_bytes(di, NOW)
        elif role == 'record':
            check(di == STATE + 0xf58 and si & 255 == 9 and b(dx, 12) == NOW and b(r8, 24) == DESC)
            check(b(cx, 72) == words((1 << 63) + 7) + self.label + U + CHILD)
            check(b(cx + 200, 32) == (CONTEXT if e.mark == 1 else bytes(32)))
            check(b(cx + 232, 12) == CLOCK)
        elif role == '_rjem_sdallocx':
            check((di, si, dx) == (CLONE, len(e.data), 0) and si > 0)
        elif role == '_Unwind_Resume':
            check(di == EXC and bool(e.raise_at))
            raise Stopped('unwind')
        else:
            raise ValueError(f'unmodeled call {role}')

    def fixture(self, e):
        self.example, self.trace = e, []
        mem = self.memory
        mem.reset(0x8000)
        b = mem.bytes_at
        self.label = vec(CLONE, len(e.data))
        mem.put_bytes(ARG, vec(NAME, len(e.data)))
        mem.put_bytes(NAME, e.data)
        mem.put_bytes(OWNER, U)
        mem.put_bytes(STATE, words(e.mark, 0x55443322))
        # Nonzero padding distinguishes a 32-bit marker test from u64.
        mem.write(STATE + 4, 4, 0xF1E2D3C4)
        mem.write(STATE + 40, 8, 0x11223344)
        mem.put_bytes(STATE + 0x60, CLOCK)
        mem.write(STATE + 0xb9a + self.shift, 1, 0x32)
        mem.put_bytes(STATE + 0x1310, DESC + b'\x09')
        mem.write(STATE + 0xf58, 8, 0 if e.journal else 1 << 63)
        mem.put_bytes(CHILDREN, words(2, ROWS, len(e.volumes) - 1))
        for j, key in enumerate([A, B]):
            mem.put_bytes(ROWS + j * 64 + 24, key)
        for g, m in self.maps.items():
            mem.put_bytes(m + 56, words(*self.seed(g)))
        mem.put_bytes(self.maps['users'], words(6, USERS, e.count))
        mem.put_bytes(self.maps['fees'], words(2, FEES, 2))
        first = K if e.collision else edit(K, e.miss_at, b'\x00')
        mem.put_bytes(USERS + 0x48, first)
        snapshot = b(STATE, 0x4800)
        status = 'ok'
        try:
            result = self.run(self.start, {x.RDI: OUT, x.RSI: ARG, x.RDX: OWNER, x.RCX: STATE})
            require(result == OUT, 'return pointer')
        except Stopped as stop:
            status = str(stop)
        exp_status, exp_trace, exp_out, wrote = expected(e, self.copy)
        prefix = f'{self.copy} {e.label}'
        require((status, self.trace) == (exp_status, exp_trace), f'{prefix}: {status} {self.trace} vs {exp_trace}')
        require(b(OUT, 128) == exp_out, f'{prefix} result {b(OUT, 128).hex()}')
        require(b(STATE, 0x4800) == snapshot and b(NAME, len(e.data)) == e.data, f'{prefix} input clobber')
        policy = words(1) + e.left if wrote else POISON * 128
        require(b(FEEROW, 136) == policy + POISON * 8, f'{prefix} inherited policy')
        require(b(USERROW, 128) == b(HOLDROW, 128) == POISON * 128, f'{prefix} unexpected entry write')
        return (e.label, status, self.trace, exp_out.hex(), policy.hex())


def expected(e, copy):
    trace = ['derive_key']
    empty = POISON * 128

    def err(value):
        return 'ok', trace, b'\x0f' + POISON * 15 + value, False

    if e.key_error:
        return err(error(e.key_error))
    if e.count > 1:
        trace.extend(['hash', 'find_user'])
    if e.collision:
        return err(b'\xe7\x00' + K + POISON * 90)
    trace.append('children')
    if copy == 'central':
        total = 0
        for amount in e.volumes:
            trace.append('volumes')
            total += amount
            if total > MAX:
                trace.append('overflow')
                total = MAX
    else:
        trace.append('sum')
    if e.data:
        trace.append('_rjem_malloc')
        if e.no_memory:
            return 'allocation', trace + ['handle_error'], empty, False
        trace.append('memcpy')
    trace.append('append')
    if e.row_error:
        return err(error(e.row_error))
    trace.extend(['get_policy', 'get_policy'])
    if e.different:
        trace.extend(['hash', 'find_policy', 'settings'])
    trace.extend(['hash', 'find_user', 'profile'])
    trace.extend(['hash', 'holding_key_h'] if copy == 'central' else ['holding_key'])
    trace.append('holdings')
    if e.mark == 1:
        trace.append('context')
    if copy == 'recording' and e.journal:
        trace.extend(['now', 'record'])
    elif e.data:
        trace.append('_rjem_sdallocx')
    if e.raise_at:
        role, _, ordinal = e.raise_at.partition('#')
        at = [j for j, call in enumerate(trace) if call == role][int(ordinal or 1) - 1]
        cleanup = ['_rjem_sdallocx'] if e.data else []
        return 'unwind', trace[:at + 1] + cleanup + ['_Unwind_Resume'], empty, 'settings' in trace[:at]
    return 'ok', trace, b'\x07' + CHILD + POISON * 107, e.different


def check(copy, start, code, bindings, sites, decoded):
    probe = Probe(copy, start, code, bindings, sites)
    results = [probe.fixture(case) for case in examples(copy)]
    misses = [i.address - start for i in decoded if i.address not in probe.seen]
    branches = {i.address - start for i in decoded if i.mnemonic.startswith('j') and i.mnemonic != 'jmp'}
    require(probe.hits == {s[2] for s in sites if s[2]}, 'unvisited cleanup')
    require(len(probe.usage) == len([i for i in decoded if i.mnemonic == 'call']), 'unvisited helper')
    require(probe.branches == branches, 'unvisited decision')
    return results, dict(
        cases=len(results), result_sha256=hashlib.sha256(repr(results).encode()).hexdigest(),
        instructions_seen=len(probe.seen), unseen_offsets=misses, call_sites=len(probe.usage),
        cleanup_offsets=sorted(probe.hits), conditional_sites=len(branches), observed_edges=len(probe.edges),
        unwind_cases=sum(status == 'unwind' for _, status, *_ in results),
    )
