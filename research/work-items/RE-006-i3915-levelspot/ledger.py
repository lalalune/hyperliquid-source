"""Offline spot hold release comparison, using synthetic user, pair and token rows."""
import x86_115 as x

RELEASE, CONVERT = 0x3c0daf0, 0x3c479c0
EDGES = {0x64e4ef8:CONVERT, 0x64e4ea8:0x4524e40, 0x64df830:0x1680c10, 0x64df620:0x1680cbf}
SLOTS = {0x4524e40:'shortfall', 0x1680c10:'metadata', 0x1680cbf:'bounds'}
DIRECT = {0x4717440:'user_key', 0x3ee69c0:'lookup', 0x4717fb0:'user_entry',
          0x3ccabb0:'token_entry', 0x3f16820:'balance', 0x3c003c0:'update'}
PAIRS, TOKENS, USER_STATE, BALANCE = [x.HEAP_BASE + i*0x4000 for i in range(16,20)]
MAX = (1 << 64)-1


def check(ok, msg):
    if not ok:
        raise ValueError(msg)


class Report(Exception):
    pass


def reference(c, side, px, quantity):
    """Arithmetic hypothesis checked against the two helper bodies."""
    if c.asset >= 4:
        return ['bounds']
    if side:
        if c.unlisted or not 0 <= c.decimals <= 19:
            return ['metadata']
        token, amount = 2, quantity * 10**c.decimals
    else:
        token, amount = 3, quantity * px
    if amount > MAX:
        return ['overflow']
    return ['debit', token, amount, c.hold, max(c.hold-amount, 0), amount > c.hold]


class Ledger(x.Machine):
    """Interpret the two arithmetic FDEs. User and token index operations are contracts."""
    def __init__(self, image):
        super().__init__(image)
        self.extents = [image.exact_fde(v) for v in (RELEASE, CONVERT)]
        check([e-s for s,e in self.extents] == [317,277], 'spot helper extents')
        check(all(image.relative()[k] == v for k,v in EDGES.items()), 'spot GOT references')
        self.memory.statics = dict(EDGES)
        self.real = {CONVERT}
        self.calls = {k:lambda m,role=v: m.invoke(role) for k,v in DIRECT.items()}
        self.slots = {k:lambda m,role=v: m.invoke(role) for k,v in SLOTS.items()}
        self.step_limit = 480
        self.count = 0

    def read_code(self, va, count):
        end, = [e for start,e in self.extents if start <= va < e]
        return super().read_code(va, min(count, end-va))

    def invoke(self, name):
        a,b,d = [self.regs[r] for r in (x.RDI,x.RSI,x.RDX)]
        led, m, c = self.address_book, self.memory, self.c
        self.trace.append(name)
        def q(p):
            return m.read(p,8)
        def user(p):
            return m.bytes_at(p,20) == self.user
        self.regs[x.RAX] = x.POISON
        if name == 'user_key':
            check((a,b) == (21,33) and user(d), 'user_key')
            self.regs[x.RAX] = 81
        elif name == 'lookup':
            check((a,b) == (led+0x388,81) and user(q(d)), 'lookup')
            self.regs[x.RAX] = 7 if c.existing else 0
        elif name == 'user_entry':
            check(q(a+8) == led+0x370, 'entry pointer')
            if c.existing:
                check((q(a),q(a+16),q(a+24),q(a+32)) == (0,7,led+0x388,81), 'existing user')
            else:
                check((q(a),q(a+16)) == (led+0x388,81) and user(a+24), 'vacant user')
            self.regs[x.RAX] = USER_STATE
        elif name == 'token_entry':
            check(b == USER_STATE and d in (2,3), 'token_entry')
            self.token = d
            m.write(a,8,BALANCE)
        elif name == 'balance':
            check(q(a) == BALANCE, 'balance')
            self.regs[x.RAX] = BALANCE
        elif name == 'update':
            check(a == led+0x590 and user(b) and d == self.token, 'update')
            check(q(BALANCE+8) == c.hold, 'hold changed before update')
        elif name == 'shortfall':
            check(a == 0 and b == 0x6487478, 'shortfall')
        elif name == 'bounds':
            check((a,b,d) == (c.asset,4,0x6476678), 'pair bounds')
            raise Report(name)
        elif name == 'metadata':
            check(a == (0x64768d8 if c.unlisted else 0x6476a48), 'metadata report')
            raise Report(name)
        else:
            raise ValueError('unmodeled release edge')

    def step(self, ins):
        if ins.va == 0x3c0db19:
            # Capture the converter result before the caller inspects its tag.
            out = self.regs[x.RSP]+0x20
            self.converted = tuple(self.memory.read(out+i,8) for i in (0,8,16))
        return super().step(ins)

    def apply(self, c, regs, user):
        self.count += 1
        self.trace = []
        self.c, self.user = c,user
        self.converted = None
        self.token = None
        led, who, asset, side, px, quantity = regs
        self.address_book = led
        m = self.memory
        m.reset(20*0x4000)
        m.put_bytes(who,user)
        m.write(led+0x3a8,8,21)
        m.write(led+0x3b0,8,33)
        for offset,pointer in [(0x10,PAIRS),(0x28,TOKENS)]:
            m.write(led+offset,8,4)
            m.write(led+offset+8,8,pointer)
            m.write(led+offset+16,8,4)
        if asset < 4:
            m.write(PAIRS+32*asset,8,6 if c.unlisted else 2)
            m.write(PAIRS+32*asset+8,8,3)
        m.write(TOKENS+2*0x158+0x48,1,1)
        m.write(TOKENS+2*0x158+0x49,1,c.decimals+1)
        m.write(BALANCE+8,8,c.hold)
        try:
            self.run(RELEASE,dict(zip((x.RDI,x.RSI,x.RDX,x.RCX,x.R8,x.R9),regs)))
        except Report as e:
            result = [e.args[0]]
        else:
            tok, tag, amount = self.converted
            check(tag in (0,1), 'converter amount tag')
            if tag == 1:
                check(self.trace[:6] == list(DIRECT.values()) and self.token == tok, 'hold callbacks')
                result = ['debit',tok,amount,c.hold,m.read(BALANCE+8,8),'shortfall' in self.trace]
            else:
                check(not self.trace and m.read(BALANCE+8,8)==c.hold, 'overflow changes hold')
                result = ['overflow']
        expected = reference(c,side & 255,px,quantity)
        check(result == expected, ('spot quantity',result,expected))
        return result


# RE-006-i3915-remove-counters identifies these two tag-1 instantiations.
COUNTERS = (0x5913430, 0x5913b20)
COUNT_EDGES = {0x4ef4560:'key', 0x4eff000:'lookup', 0x582c250:'state', 0x4dc85c0:'extra',
               0x4da8ba0:'remove', 0x4dc7110:'events', 0x4da51e0:'set', 0x51d4750:'append'}
PERSON, STATS, RING, ROWS, EVENTS = [x.HEAP_BASE + i*0x4000 for i in range(20,25)]


class Counts(x.Machine):
    """Read the outer counter updates over controlled user lookup and event-set results."""
    def __init__(self, image, shift):
        super().__init__(image)
        self.base, self.end = image.exact_fde(COUNTERS[int(shift != 0)])
        check(self.end-self.base == 586, 'counter extent')
        self.shift = shift
        self.calls = {addr:lambda m,role=role:m.invoke(role) for addr,role in COUNT_EDGES.items()}
        self.step_limit = 300
        self.count = 0

    def read_code(self, va, count):
        check(self.base <= va < self.end, 'counter FDE')
        return super().read_code(va, min(count,self.end-va))

    def invoke(self, name):
        a,b,d = [self.regs[r] for r in (x.RDI,x.RSI,x.RDX)]
        self.trace.append(name)
        start, m, c = self.start, self.memory, self.c
        def q(p):
            return m.read(p,8)
        def user(p):
            return m.bytes_at(p,20) == self.user
        self.regs[x.RAX] = x.POISON
        if name == 'key':
            check((a,b) == (45,67) and user(d), 'counter key')
            self.regs[x.RAX] = 37
        elif name == 'lookup':
            check(a == start+0x18 and b == 37 and user(q(d)), 'counter lookup')
            self.regs[x.RAX] = 3 if c.existing else 0
        elif name == 'state':
            check(q(a+8) == start, 'counter state map')
            if c.existing:
                check((q(a),q(a+16),q(a+24),q(a+32)) == (0,3,start+0x18,37), 'old count')
            else:
                check((q(a),q(a+16)) == (start+0x18,37) and user(a+24), 'default count')
            self.regs[x.RAX] = STATS
        elif name == 'extra':
            check(b == start+0xd0 and user(d), 'secondary entry')
            m.write(a,8,int(c.secondary != 'vacant'))
            m.write(a+8,8,ROWS if c.secondary == 'tree' else 0)
            m.write(a+16,8,RING)
            m.write(a+24,8,1)
            self.entry = a+8
        elif name == 'remove':
            check(b == self.entry, 'remove secondary')
        elif name == 'events':
            check(b == start+0x90 and user(d), 'event row')
            m.write(a,8,EVENTS)
        elif name == 'set':
            check(q(a) == EVENTS,'event set')
            self.regs[x.RAX] = EVENTS
        elif name == 'append':
            check((a,b,d) == (EVENTS,1,c.asset),'spot removal tag and asset')
        else:
            raise ValueError('counter edge')

    def apply(self,c,world,kind,user):
        self.count += 1
        self.trace = []
        self.user, self.c = user,c
        self.start = world + 0x968 + self.shift
        m = self.memory
        m.reset(25*0x4000)
        m.put_bytes(PERSON,user)
        m.write(self.start+0x38,8,45)
        m.write(self.start+0x40,8,67)
        initial = c.volume if c.existing else 0
        m.write(STATS+0x20,8,initial)
        m.write(self.start+0x100,8,c.volume)
        # Logical row one wraps to physical index zero in the deque. The
        # tree's value area starts one word beyond the node pointer.
        for i,v in enumerate((3,ROWS,2,2)):
            m.write(RING+8*i,8,v)
        address = ROWS + (16 if c.secondary == 'tree' else 24)
        m.write(address,8,c.volume)
        self.run(self.base,{x.RDI:world, x.RSI:PERSON, x.RDX:c.asset, x.RCX:kind})
        special = kind == 10
        has_row = c.secondary != 'vacant'
        drop = special and has_row and c.volume <= 1
        expected_trace = ['key','lookup','state'] + (['extra'] if special else [])
        expected_trace += (['remove'] if drop else []) + ['events','set','append']
        check(self.trace == expected_trace,'counter callbacks')
        got = [m.read(STATS+0x20,8), m.read(self.start+0x100,8), m.read(address,8), drop]
        expected = [max(initial-1,0),max(c.volume-int(special),0),
                    c.volume-int(special and has_row and not drop),drop]
        check(got == expected, ('counters',got,expected))
        return got
