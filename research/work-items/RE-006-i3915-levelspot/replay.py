"""RE-006 #3915 spot pair. Adapted from the MIT levelperp interpreter.
Synthetic memory only. Arithmetic helpers run through bounded static interpretation.
"""
from ledger import Ledger, Counts
from collections import Counter
from dataclasses import dataclass, replace
from hashlib import sha256
import struct
import x86_115 as x
from x86_115 import RAX, RDX, RDI, RSI, RCX, R8, R9, RSP

Q = 1 << 63
MASK = (1 << 64) - 1
USER = bytes(range(1, 21))
BUILDER = bytes(range(101, 121))
CLOCK = struct.pack('<III', 0xfb9c03, 32410, 956421)
BOOK, WORLD, USER_PTR, JOURNAL, MARKETS, SLAB, STATE, BUFF, GROWN, QUEUE, ROOT, NODE, CHILDREN, LEGS, COPY = [
    x.HEAP_BASE + 0x4000 * i for i in range(15)
]
SLOT = 2
FAULT = 0xFEE11E
REGS = (RDI, RSI, RDX, RCX, R8, R9)


def check(ok, msg):
    if not ok:
        raise ValueError(msg)


def digest(blob):
    return sha256(blob).hexdigest()


@dataclass(frozen=True)
class Case:
    path: str = 'slab'
    side: int = 0
    price: int = 31337
    asset: int = 1
    kind: int = 10
    oid: int = 93
    slot: str = 'ok'
    level: str = 'wrap'
    prune: str = 'some'
    linked: str = 'rows'
    children: int = 2
    grow: int = 0
    counted: int = 1
    reason: int = 2
    remaining: int = 177
    decimals: int = 3
    hold: int = 1234567
    existing: int = 1
    unlisted: int = 0
    volume: int = 3
    secondary: str = 'tree'
    fail: str = ''


def pack(*words):
    return struct.pack('<' + 'Q'*len(words), *(v & MASK for v in words))


def row(kind):
    # Opaque row fixture. Empty strings and child Vec, scalar fields distinguished across callbacks.
    b = bytearray(168)
    for i in range(4):
        struct.pack_into('<QQQ', b, 24*i, 0, (8 if i == 2 else 1), 0)
    for i in range(6):
        struct.pack_into('<Q', b, 96+8*i, 0x1000 * kind + 91*i)
    b[0x91] = int(kind != 3)
    b[0xa5] = kind + 1
    return bytes(b)


def terms(c, removed=False):
    b = bytearray(0xb8)
    payload = 0 if c.path == 'trail0' else 1
    b[:16] = pack(payload, 1900)
    b[0x30:0x48] = pack(c.children, CHILDREN if c.children else 8, min(1, c.children))
    b[0x48:0x58] = pack(c.kind + int(removed), 0x1111)
    n = {'none': 0, 'empty': 0, 'rows': 2, 'reserved': 0, 'overflow': (1 << 59)}[c.linked]
    cap = {'none': Q, 'empty': 0, 'rows': 5, 'reserved': 5, 'overflow': n}[c.linked]
    b[0x58:0x78] = pack(cap, LEGS if cap else 8, n, 45)
    b[0x78:0x8c] = BUILDER
    b[0x90:0xa0] = pack(c.price + 23*int(removed), 0x7281)
    b[0xb2] = c.side ^ int(removed)
    return bytes(b)


def order(c, removed=False):
    b = bytearray(0x110)
    b[0x20:0xd8] = terms(c, removed)
    b[0xe0:0xf8] = pack(c.remaining if removed else 181, 300, c.oid)
    b[0xf8:0x10c] = USER
    return bytes(b)


def pending(c):
    if c.path == 'slab':
        return pack(3) + bytes(0xd0)
    if c.path == 'trigger':
        return pack(2) + terms(c) + pack(703, 1, 0)
    return terms(c) + pack(1, 0, 3177, 8181)


class Finished(Exception):
    pass


class RingSearch(x.Machine):
    """Bounded leaf on an isolated synthetic copy of the caller's ring and key."""
    base = 0x57f3ce0

    def __init__(self, image):
        super().__init__(image)
        _, self.end = image.exact_fde(self.base)
        check(self.end-self.base == 357, 'search FDE')
        self.step_limit = 500
        self.count = 0

    def read_code(self, va, count):
        check(self.base <= va < self.end, 'search outside FDE')
        return super().read_code(va, min(count,self.end-va))

    def lookup(self, source, side, ptr):
        # Copy the key to a separate area so the nested stack cannot alias it.
        self.memory.put_bytes(USER_PTR, source.bytes_at(ptr,8))
        self.memory.put_bytes(side, source.bytes_at(side,32))
        self.memory.put_bytes(QUEUE, source.bytes_at(QUEUE,136*5))
        self.count += 1
        result = self.run(self.base, {RDI: side, RSI: USER_PTR})
        return result & 255, self.regs[RDX]


class Replay(x.Machine):
    """Interpret only this function. Intercept calls at decoded instructions before transfer."""
    def __init__(self, image, base, code, sites, pads, shift):
        super().__init__(image)
        self.base, self.code = base, code
        self.sites, self.pads = sites, pads
        self.shift = shift
        self.hits, self.forks = set(), set()
        self.search = RingSearch(image)
        self.ledger = Ledger(image)
        self.counters = Counts(image,shift)
        # The target loads the memcpy pointer once for two adjacent register calls.
        # A synthetic value denotes the import. No foreign function is invoked.
        self.memory.statics[0x64df508] = 0x64df508

    def read_code(self, va, count):
        i = va - self.base
        check(0 <= i < len(self.code), ('outside body', hex(va)))
        return bytearray(self.code[i:i+count])

    def initialize(self, case):
        self.c = c = case
        self.fail = c.fail.split(',') if c.fail else []
        self.trace, self.counts = [], Counter()
        self.seen.clear()
        self.steps = 0
        self.step_limit = 1600
        self.xmm = [x.POISON | x.POISON << 64]*16
        self.unsupported_flags.clear()
        self.unwinding = False
        self.expected_row = None
        self.key = (c.price if c.side else -c.price) & MASK
        self.metadata = WORLD + 0x90
        self.hold = None
        self.updated_counts = None
        self.ledger_fault = False
        self.side = BOOK + 0xa8 + 32*c.side
        self.slot = {'bounds': SLOT + 1, 'huge': MASK}.get(c.slot, SLOT)
        self.publication = []
        self.copies = []
        self.search_result = None
        m = self.memory
        m.reset(15*0x4000)
        m.put_bytes(USER_PTR, USER)
        m.put_bytes(WORLD + 0x60, CLOCK)
        m.write(WORLD + self.shift + 0xa58, 8, x.to_bits(0.3125))
        m.put_bytes(BOOK + 0x80, pack(3, SLAB, 3))
        m.write(BOOK + 0x110, 8, c.asset)
        m.put_bytes(SLAB + 0x110*SLOT, order(c))
        if c.slot == 'free':
            m.write(SLAB + 0x110*SLOT, 8, 2)
        m.put_bytes(JOURNAL, pack(1 if c.grow else 3, BUFF, 1))
        m.put_bytes(BUFF, bytes([0x8c])*712)
        m.put_bytes(LEGS, bytes(range(64)))
        m.put_bytes(CHILDREN, pack(940, 941))
        self.hit = 0
        self.prepare_levels()

    def prepare_levels(self):
        m, c = self.memory, self.c
        if c.level.startswith('tree'):
            m.put_bytes(self.side, pack(Q, 0 if c.level == 'tree0' else ROOT, int('child' in c.level), 5))
            # Small signed keys in the tree fixtures. Internal children lie after the eleven possible keys.
            for node, keys in [(ROOT, [-51000, -8000, 8000, 51000]), (NODE, [-38000, -31337, -31000])]:
                if c.level == 'treehit' and node == ROOT:
                    keys.insert(1 if not c.side else 3, c.price if c.side else -c.price)
                if c.level == 'treechildmiss' and node == NODE:
                    keys = [31000, 32000, 38000] if c.side else [-38000, -32000, -31000]
                if c.level == 'treechildhit' and node == NODE and c.side:
                    keys = [31000, 31337, 38000]
                if c.level == 'treefull':
                    keys = list(range(-5, 6))
                if c.level == 'treeempty':
                    keys = []
                m.write(node + 0x5e2, 2, len(keys))
                m.put_bytes(node + 0x588, pack(*keys))
                if c.level in ('treehit', 'treechildhit', 'treefull') and (self.key in [v & MASK for v in keys]):
                    if node == ROOT or 'child' in c.level:
                        self.hit = node + 128*[v & MASK for v in keys].index(self.key)
            m.write(ROOT + 0x5e8 + (3 if c.side else 1)*8, 8, NODE)
            return
        # Five reserved rows. Produce actual sorted keys even across the wrap.
        k = self.key if self.key < Q else self.key - (1 << 64)
        head, n = 4, 3
        ix = {'wrap': 2, 'flat': 0, 'bounds': 3, 'miss': 1,
              'empty': 0, 'single': 0, 'contiguous': 1, 'split': 1, 'missend': 3}[c.level]
        if c.level in ('empty','single'):
            n = int(c.level == 'single')
        if c.level == 'contiguous':
            head = 1
        absent = c.level in ('miss','empty','missend')
        if c.level == 'wrap' and k < -Q+2:
            ix = 0
        m.put_bytes(self.side, pack(5, QUEUE, head, n))
        for j in range(n):
            price = k + j - ix + int(absent and j >= ix)
            m.write(QUEUE + 136*((head+j) % 5), 8, price & MASK)
        self.search_result = (int(absent), ix)
        if not absent and ix < n:
            self.hit = QUEUE + 136*((head+ix) % 5) + 8


    def event(self, ptr):
        c, m = self.c, self.memory
        check(m.read(ptr,8)==3 and m.read(ptr+8,8)==Q,'cancel tag/marker')
        check(m.bytes_at(ptr+16,168)==self.expected_row, 'row bytes')
        check(m.bytes_at(ptr+240,12)==CLOCK, 'event clock')
        check(m.bytes_at(ptr+252,20)==USER and m.read(ptr+272,1)==c.reason, 'event user/reason')
        cap = m.read(ptr+184,8)
        values = [c.path, c.reason, digest(self.expected_row), cap]
        if c.linked != 'none':
            n = 2 if c.linked == 'rows' else 0
            check((cap, m.read(ptr+192,8), m.read(ptr+200,8)) == (n, COPY if n else 8, n), 'linked vec')
            check(m.read(ptr+208,8)==45 and m.bytes_at(ptr+216,20)==BUILDER, 'linked fields')
            check(m.bytes_at(COPY,n*32)==bytes(range(n*32)), 'linked clone')
            values += [n, digest(m.bytes_at(COPY,n*32))]
        else:
            check(cap == Q, 'absent link')
        return values

    def invoke(self, role, regs, fault):
        c, m, tr = self.c, self.memory, self.trace
        a,b,d,e,f,g = regs
        def at(p,n): return m.bytes_at(p,n)
        def q(p): return m.read(p,8)
        def arg(pred): check(pred,(role,'arguments',tuple(map(hex,regs))))
        def pair(first, second):
            self.regs[RAX], self.regs[RDX], self.keep_rdx = first, second, True
        self.regs[RAX] = x.POISON
        if role == 'memcpy':
            self.copies.append(d)
            arg(0 < d <= 712)
            m.copy(a,b,d)
            self.regs[RAX] = a
            return
        count = q(JOURNAL + 16)
        check(count in (1, 2), 'journal length at helper')
        if count == 2:
            self.event(q(JOURNAL + 8) + 712)
        self.publication.append(count)
        tr.append(role)
        if role in ('orphan','detach','unparent'):
            arg(a == BOOK and at(b,20)==USER and d==c.oid)
        elif role == 'entry':
            arg(b==BOOK+0xe8 and at(d,20)==USER)
            m.put_bytes(a, pack(0,STATE))
        elif role in ('state_wait','state_slot'):
            arg(q(a+8)==STATE)
            if role=='state_slot':
                arg(at(b,20)==USER and q(d)==self.slot)
            self.regs[RAX] = STATE
        elif role == 'take':
            arg(b==STATE+0x20 and q(d)==c.oid)
            m.put_bytes(a,pending(c))
        elif role == 'remove_oid':
            arg(a==BOOK and q(b)==c.oid)
            pair(int(c.slot!='noid'), self.slot)
        elif role == 'tracker':
            arg(a==BOOK+0x38 and at(b,20)==USER and d==c.oid)
        elif role == 'search':
            arg(a==self.side and q(b)==self.key and self.search_result is not None)
            # The forged success-at-length case tests the wrapper's own guard.
            result = self.search_result if c.level == 'bounds' else self.search.lookup(m,a,b)
            check(result == self.search_result, ('search result',result,self.search_result))
            pair(*result)
        elif role == 'maintain':
            arg(self.hit!=0 and a==self.hit and at(b,12)==CLOCK and d==BOOK+0x80)
            arg(self.xmm[0]&MASK==x.to_bits(0.3125))
        elif role == 'unlink':
            arg((b,d,e,f,g)==(BOOK+0x80,self.slot,c.asset,JOURNAL,BOOK+0x118))
            arg(q(self.regs[RSP])==self.hit)
            if c.slot=='noresult':
                m.write(a,8,2)
            else:
                m.put_bytes(a,order(c, True)+pack(int(c.prune!='no')))
        elif role == 'prune':
            arg(b==self.side and q(d)==self.key)
            m.put_bytes(a,pack(2 if c.prune=='none' else 0)+bytes(120))
        elif role == 'drop_level':
            arg(q(a)==0)
        elif role in ('waiting','resting'):
            if role=='waiting':
                arg(b==BOOK and at(d,216)==pending(c) and at(e,20)==USER and f==c.oid and g==self.metadata)
                self.expected_row = row(1 if c.path == 'trigger' else 2)
            else:
                arg(b==BOOK and at(d,272)==order(c, True) and e==self.metadata)
                m.put_bytes(a+168,pack(1 | (0xbebe<<32)))
                self.expected_row = row(3)
            m.put_bytes(a,self.expected_row)
        elif role == 'clone':
            arg(at(b,24)==terms(c)[0x58:0x70])
            n=q(b+16)
            arg(n in (0,2))
            if n:
                m.copy(COPY, LEGS, n*32)
            m.put_bytes(a,pack(n, COPY if n else 8, n))
        elif role == 'malloc':
            arg(a==64)
            self.regs[RAX]=0 if c.slot=='oom' else COPY
        elif role == 'alloc_error':
            arg((a,b)==((8,64) if c.slot=='oom' else (0,0)))
        elif role=='grow':
            arg(a==JOURNAL and q(a+16)==q(a)==1)
            if not fault:
                m.copy(GROWN,BUFF,712)
                m.put_bytes(JOURNAL,pack(3,GROWN))
        elif role=='remove_index':
            arg(a==STATE+0x40 and q(b)==self.slot)
            self.regs[RAX]=c.counted
        elif role=='counter':
            arg(a==WORLD and at(b,20)==USER and d==c.asset and e==c.kind)
            if not fault:
                self.updated_counts = self.counters.apply(c,a,e,at(b,20))
        elif role=='release':
            removed = int(c.path == 'slab')
            arg(a == WORLD + 0x80 and b == USER_PTR and d == c.asset)
            arg(e & 255 == c.side ^ removed)
            arg(f == (c.price+23*removed) & MASK and g == (c.remaining if removed else 0))
            tr[-1] = ['release',e & 255,f,g]
            if not fault:
                self.hold = self.ledger.apply(c,regs,USER)
                self.ledger_fault = self.hold[0] in ('metadata','bounds')
        elif role=='free':
            arg(d&0xffffffff==0)
            arg((a,b) in ((CHILDREN,c.children*8),(LEGS,5*32)))
            tr[-1]=[role,a-CHILDREN,b]
        elif role=='unwrap':
            arg(b==43)
            arg(f==0x64a3508 and a==0x91f9eb and e==0x64a35e0)
            tr[-1]=[role,hex(f)]
        elif role=='drop_terms':
            arg(at(a,184)==terms(c, c.path=='slab'))
        elif role=='drop_event':
            self.event(a)
        elif role=='drop_row':
            arg(at(a,168)==self.expected_row)
        elif role in ('resume','abort'):
            arg(self.unwinding)
            if role=='resume':
                arg(a==FAULT)
            raise Finished(role)
        else:
            raise ValueError('unknown role '+role)

    def step(self, ins):
        off = ins.va - self.base
        if ins.op not in ('call','calli'):
            pc = super().step(ins)
            if ins.op == 'jcc':
                self.forks.add((off, pc==ins.target))
            return pc
        role, dst = self.sites[off]
        self.hits.add(off)
        if ins.op == 'call':
            actual = ins.target
        elif ins.a[0] == 'r':
            actual = self.get(ins.a,8)
            check(role == 'memcpy','unrecognized register call')
        else:
            actual = self.address(ins.a)
        check(dst==actual, ('edge',hex(ins.va),role,hex(actual),hex(dst)))
        self.counts[role]+=1
        inject = bool(self.fail and self.fail[0] in (role,role+str(self.counts[role])))
        regs = tuple(self.regs[r] for r in REGS)
        self.stub(lambda _:self.invoke(role,regs,inject))
        if inject:
            self.fail.pop(0)
        if inject or role in ('unwrap','alloc_error') or (role == 'release' and self.ledger_fault):
            p = self.pads.get(off,0)
            self.trace.append('fault')
            if not p:
                raise Finished('propagate')
            self.unwinding=True
            self.regs[RAX]=FAULT
            self.regs[RDX]=0
            return self.base+p
        return ins.next

    def replay(self, c):
        self.initialize(c)
        try:
            outcome = self.run(self.base,dict(zip(REGS,(BOOK,c.oid,USER_PTR,WORLD,JOURNAL,c.reason)))) & 255
        except Finished as e:
            outcome=e.args[0]
        check(not self.fail,('injection missed',self.fail,c))
        m=self.memory
        pointer=m.read(JOURNAL+8,8)
        n=m.read(JOURNAL+16,8)
        check(n in (1,2) and pointer in (BUFF,GROWN), 'vector metadata')
        check(m.bytes_at(pointer,712)==bytes([0x8c])*712,'preceding event')
        event=self.event(pointer+712) if n==2 else None
        return [self.trace, outcome, n, pointer == GROWN, event, self.publication, self.hold, self.updated_counts]

def cases():
    for path in ['trigger','trail0','trail1','slab']:
        t=Case(path=path)
        for j,linked in enumerate(['none','empty','reserved','rows']):
            for grow in [0,1]:
                yield replace(t,linked=linked,grow=grow,kind=[0,1,10,9][j],reason=[0,2,11,15][j],children=0 if j in (0,2) else 2)
        for asset in [0,2,3,4,9999,10000,20000,MASK]:
            yield replace(t,asset=asset,oid=MASK if asset%2 else 0)
        for inj in ['orphan','detach','unparent','entry','state_wait','take','tracker','grow','counter','grow,drop_event','release']:
            yield replace(t,fail=inj,grow=1)
        if path!='slab':
            yield replace(t,fail='waiting')
            yield replace(t,slot='oom')
            yield replace(t,linked='overflow')
            yield replace(t,slot='oom',fail='drop_row')
    for level in ['flat','wrap','miss','bounds','empty','single','contiguous','split','missend','tree0','treehit','treemiss','treechildhit','treechildmiss']:
        for side in [0,1]:
            for prune in ['no','none','some']:
                yield Case(level=level,side=side,prune=prune,counted=int(prune!='no'),grow=side)
    for slot in ['noid','bounds','huge','free','noresult']:
        yield Case(slot=slot)
    for price in [0,1,Q-1,Q,MASK]:
        for side in [0,1]:
            yield Case(price=price,side=side)
    for inj in ['remove_oid','search','maintain','unlink','prune','drop_level','resting','clone','entry2','state_slot','remove_index','clone,drop_row']:
        yield Case(fail=inj)

    for side in [0, 1]:
        yield Case(level='treemiss', side=side, price=65000)
        yield Case(level='treeempty', side=side)
        for price in (0, 1, 5, 6, Q - 1):
            yield Case(level='treefull', side=side, price=price)
        yield Case(side=side, counted=0, prune='some', grow=1)
    for path in ['trigger', 'trail0', 'trail1', 'slab']:
        yield Case(path=path, linked='reserved', children=0, grow=1, fail='grow')
        yield Case(path=path, linked='none', children=0, grow=0, fail='counter')
    yield Case(asset=20000, slot='noid')
    yield Case(path='trigger', linked='overflow', fail='drop_row')

    # Sweep residual quantity, decimal scale, an exactly fitting hold and its
    # immediate neighbors. The fixture flips side during unlink deliberately.
    for side in (0,1):
        for n in (0,1,7,MASK):
            for hold in (0, 70, MASK):
                yield Case(price=47, remaining=n, decimals=1, hold=hold, side=side, existing=hold&1)
        for n in (0, 1, 3):
            for delta in (-1, 0, 1):
                due = n * (70 if side else 10)
                if due + delta >= 0:
                    yield Case(price=47, remaining=n, decimals=1, hold=due+delta, side=side,
                               counted=0, existing=int(delta<0))
    for power in (-1, 0, 1, 2, 3, 4, 7, 8, 12, 15, 16, 17, 18, 19, 20, 31, 32):
        for n in (1,2):
            yield Case(decimals=power, remaining=n, hold=MASK)
    for path in ('trigger','trail0','trail1','slab'):
        for side in (0,1):
            yield Case(path=path, side=side, unlisted=1)
            yield Case(path=path, side=side, hold=0, existing=0)
            yield Case(path=path, side=side, price=Q, existing=0)

    for path in ('trigger','slab'):
        for secondary in ('tree','ring','vacant'):
            for volume in (0,1,2,MASK):
                yield Case(path=path,secondary=secondary,volume=volume)
            yield Case(path=path,secondary=secondary,kind=266,volume=2)
