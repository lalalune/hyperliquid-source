"""Interpret three maker steps with caller-supplied business decisions and synthetic book rows."""
import hashlib
import itertools
import struct
import subprocess
import tempfile
from pathlib import Path

import x86_115 as x

EX, HOUSE, MAKER, TAKER, OUT, MS, TS, HEAP = (x.HEAP_BASE + n*0x2000 for n in range(8))
NONE = 1 << 63
MAX = NONE - 1
MEMCPY = 0x64df508
SLOTS = {0x64e5ae8:0x421a520, 0x64e4e80:0x44895f0, 0x64e5b18:0x4487fa0, 0x64e5b20:0x447fe90,
         0x64e4f70:0x4486790, 0x64df480:0x6355830, 0x64df4a0:0x635de30, 0x64df830:0x1680c10}


def check(ok, reason):
    if not ok:
        raise ValueError(reason)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def cases():
    for i, (side, counts, bid, mask) in enumerate(itertools.product(
            (0, 1), ((-1, 0), (0, 1), (3, -1), (1, 3), (3, 1)), (-1, 1234, 5678), (0, 1, 256, 257))):
        yield side, *counts, bid, mask, (3 if (i+i//4)%2 else 9), 41
    for side in (0, 1):
        for lots, price in ((1,MAX-1), (1,MAX), (3,MAX-1)):
            yield side, 1, 3, -1, 257, lots, price


class ProductStop(Exception):
    pass


def words(m, ptr, *values):
    m.put_bytes(ptr, struct.pack("<"+"Q"*len(values), *values))


def init_builder(m, ptr, buf, tag, count):
    if count < 0:
        words(m, ptr, NONE)
        return
    words(m, ptr, 6, buf, count, tag*10)
    m.put_bytes(ptr+32, bytes([tag])*20)
    for n in range(count):
        words(m, buf+n*32, tag*1000+n)
        m.put_bytes(buf+n*32+8, bytes([tag+1+n])*20)


class Step(x.Machine):
    def __init__(self, image, owner, rec, patches=None):
        super().__init__(image, patches)
        self.owner = owner
        self.step_start = rec["edges"][0]["destination"]
        self.return_pcs = {edge["site"]+5 for edge in rec["edges"][1:3]}
        self.builder = rec["fde"]["start"]
        self.charge = rec["priority"]["start"]
        self.release = rec["disposal"]["start"]
        self.shift = 0xb70 if owner == 1 else 0
        self.memory.statics.update(SLOTS)
        self.memory.statics[MEMCPY] = MEMCPY
        self.calls = {0x44e0810:self.diagnostic, self.charge:self.success, self.release:self.discard}
        self.slots = {0x421a520:self.ordinary, 0x44895f0:self.position, 0x4487fa0:self.fees,
                      0x447fe90:self.limits, 0x4486790:self.margin, 0x6355830:self.alloc,
                      0x635de30:self.free, 0x1680c10:self.stop, MEMCPY:self.copy}

    def diagnostic(self, cpu):
        check(self.memory.read(self.regs[x.RDI],2) == 0x156, "unexpected error initialization")

    def ordinary(self, cpu):
        self.regs[x.RAX] = 0

    def position(self, cpu):
        check(self.regs[x.RDI] == HOUSE and self.regs[x.RDX] == 10001, "position parameters")
        user = self.memory.bytes_at(self.regs[x.RSI],20)
        self.regs[x.RAX] = {bytes([11])*20:(-31)&x.MASK[8],bytes([29])*20:47}[user]

    def fees(self, cpu):
        arg = self.regs[x.RSI]
        role = len(self.roles)
        check(self.memory.read(arg+45,1) == role and role < 2, "fee role")
        check(self.memory.read(arg,8) == ((MAKER+0x78, TAKER+16)[role] if self.counts[role]>=0 else 0),
              "builder reference")
        self.roles.append(role)
        self.xmm_result = x.to_bits(0.0)

    def limits(self, cpu):
        self.regs[x.RAX] = (9, self.limit)[len(self.roles)-1]
        self.regs[x.RDX] = 9
        self.keep_rdx = True

    def success(self, cpu):
        self.quote_args()
        ptr = self.regs[x.RDI]
        self.memory.write(ptr, 2, 0x1a2)
        words(self.memory, ptr+8, self.bid+self.limit)
        self.regs[x.RAX] = ptr

    def quote_args(self):
        values = [self.regs[i] for i in (x.RSI,x.RDX,x.RCX,x.R8,x.R9)]
        check(values == [self.bid,10001,self.price,self.limit,EX], "priority arguments")
        self.quoted += 1

    def discard(self, cpu):
        check(self.memory.read(self.regs[x.RDI],2) == 0x10a, "missing-token tag")
        self.drops += 1

    def copy(self, cpu):
        ptr, src, size = (self.regs[i] for i in (x.RDI,x.RSI,x.RDX))
        check(0 < size <= 680, "copy size")
        self.memory.copy(ptr, src, size)
        self.regs[x.RAX] = ptr
        if ptr in self.allocations:
            check(size == self.allocations[ptr][1] and src in (MS,TS), "copy exact allocation")
            self.copies.append([ptr,src,size])

    def alloc(self, cpu):
        n = self.regs[x.RDI]
        check(n in (32,96), "allocation byte count")
        ptr = HEAP+256*len(self.allocations)
        self.allocations[ptr] = (self.current,n)
        self.regs[x.RAX] = ptr

    def free(self, cpu):
        ptr, n, flags = (self.regs[i] for i in (x.RDI,x.RSI,x.RDX))
        check(ptr in self.allocations and ptr not in self.released, "unowned or repeated release")
        check((n,flags) == (self.allocations[ptr][1],0), "release size and flags")
        self.released.append(ptr)

    def stop(self, cpu):
        check(self.price*self.limit >= MAX, "unexpected product stop")
        raise ProductStop

    def describe(self, ptr):
        m = self.memory
        def q(i):
            return m.read(ptr+i,8)
        def opt(i):
            check(q(i) in (0,1), "option discriminant")
            return str(q(i+8)) if q(i) else "-"
        check(q(0)==1 and q(48)==2 and m.read(ptr+268,1)==1, "participant tags")
        signed = int.from_bytes(m.bytes_at(ptr+8,8),"little",signed=True)
        text = [m.bytes_at(ptr+248,20).hex(), str(signed), str(q(240)), opt(16), opt(32),
                m.bytes_at(ptr+269,16).hex()]
        if q(184) == NONE:
            text.append("-")
        else:
            cap, buf, n = q(184), q(192), q(200)
            check(cap == n and n <= 3 and (buf in self.allocations if n else buf == 8), "owned share list")
            text.extend([m.bytes_at(ptr+216,20).hex(), str(q(208)), str(cap), str(n)])
            for i in range(n):
                at = buf+32*i
                text.extend([m.bytes_at(at+8,20).hex(), str(m.read(at,8))])
        return " ".join(text)

    def margin(self, cpu):
        m = self.memory
        ptr = self.regs[x.RSI]
        check(self.regs[x.RDI]==HOUSE, "margin house")
        check([self.describe(ptr+i*288) for i in range(2)] == self.rows, "moved pair")
        check(m.read(ptr+0x274,1)==self.side and m.read(ptr+0x250,8)==self.limit, "side and lots")
        self.regs[x.RAX] = self.mask

    def step(self, row):
        if row.va == self.builder:
            self.current = self.regs[x.RDX]
            check(self.current == len(self.rows), "side call order")
            self.participant = self.regs[x.RDI]
        if row.va == self.charge:
            self.quote_args()
        if row.va in self.return_pcs:
            self.rows.append(self.describe(self.participant))
            self.raw.append(self.memory.bytes_at(self.participant,288).hex())
        return super().step(row)

    def probe(self, case):
        self.side, a, b, self.bid, self.mask, self.limit, self.price = case
        self.counts = (a,b)
        self.roles, self.rows, self.raw, self.copies, self.released = [], [], [], [], []
        self.allocations = {}
        self.quoted = self.drops = 0
        self.real = {self.builder, 0x5b118c0}
        if self.bid == 5678:
            self.real.add(self.charge)  # execute the actual missing-token path
        m = self.memory
        m.reset(0x10000)
        m.put_bytes(EX, bytes(0x6000))
        words(m, EX+0x7c8+self.shift, HOUSE-0x510, 2)
        words(m, MAKER+0xe0, 9)
        words(m, MAKER+0xf0, 101)
        m.put_bytes(MAKER+0xf8, bytes([11])*20)
        m.put_bytes(MAKER+0xc1, bytes([1])+bytes([81])*16+bytes([1-self.side]))
        words(m, TAKER, 1, 345)
        words(m, TAKER+0x48, (1+(self.bid<<32)) if self.bid >= 0 else 0, self.price, 202)
        m.put_bytes(TAKER+0x60, bytes([29])*20+bytes([self.side,1])+bytes([91])*16)
        init_builder(m, MAKER+0x78, MS, 41, a)
        init_builder(m, TAKER+16, TS, 61, b)
        before = [m.bytes_at(v,n) for v,n in ((MAKER,272),(TAKER,136),(MS,192),(TS,192))]
        try:
            self.run(self.step_start, {x.RDI:OUT,x.RSI:10001,x.RDX:MAKER,x.RCX:EX,x.R8:TAKER,x.R9:12})
        except ProductStop:
            outcome = "product-stop"
        else:
            tag = m.read(OUT,8)
            check(tag in (1,2), "result tag")
            status = f"{m.read(OUT+672,1)} {m.read(OUT+632,8)-NONE} {m.read(OUT+664,8)}"
            if tag == 1:
                check(self.rows == [self.describe(OUT+i*288) for i in range(2)], "published sides")
                outcome = f"fill {status} {m.read(OUT+592,8)} {m.read(OUT+600,8)}"
            else:
                outcome = f"reject {status}"
        check(len(self.rows)==2 and self.roles==[0,1] and self.quoted==int(self.bid>=0), "calls")
        check(len(self.copies) == len(self.allocations) == sum(n>0 for n in self.counts), "clone count")
        for ptr, src, n in self.copies:
            check(m.bytes_at(ptr,n)==m.bytes_at(src,n), "full cloned bytes")
        check(before == [m.bytes_at(v,n) for v,n in ((MAKER,272),(TAKER,136),(MS,192),(TS,192))],
              "mutated input")
        releases = ",".join("%d/%d"%self.allocations[p] for p in self.released)
        return " | ".join([*self.rows,outcome,str(self.drops),releases])


def controls(image, owner, rec, tests, reference):
    # Only instruction bytes returned by the interpreter are changed.
    va = rec["fde"]["start"]
    central = owner == 2
    trials = [
        ("maker branch", va+(0x85 if central else 0x82), 0x75, 0x74, (0,1,3,1234,257,9,41)),
        ("priority success", va+(0xf3 if central else 0xef), 0x85, 0x84, (1,3,1,5678,257,9,41)),
        ("maker share stride", va+(0x152 if central else 0x128), 5, 4, (0,1,3,1234,257,9,41)),
        ("taker share stride", va+(0x293 if central else 0x295), 5, 4, (1,3,1,5678,257,9,41)),
        ("release size", 0x23f62c9 if central else 0x5b118e2, 5, 4, (0,1,3,-1,0,9,41)),
        ("notional upper bound", (0x59124ab,0x5912e1b,0x23f5d8e)[owner], 0x96, 0x92,
         (0,1,3,-1,257,1,MAX-1)),
    ]
    answers = []
    for name, pc, old, new, case in trials:
        check(image.blob[image.offset(pc)] == old, "control site "+hex(pc))
        mutant = Step(image,owner,rec,{pc:new})
        i = next(i for i,c in enumerate(tests) if c[:5] == case[:5] and c[6] == case[6])
        try:
            actual = mutant.probe(tests[i])
        except ValueError as exc:
            result = str(exc)
        else:
            check(actual != reference[i], "undetected "+name)
            result = actual
        check(pc in {j for row in mutant.cache.values() for j in range(row.va,row.next)}, "unreached control")
        answers.append(dict(name=name, case=i, va=pc, old=old, new=new, result=result))
    return answers


def replay(image, records, model, here, work):
    check(all(image.relative()[slot] == dest for slot,dest in SLOTS.items()), "RELA hook")
    tests = list(cases())
    raw_input = "".join(" ".join(map(str,(i,*t)))+"\n" for i in range(3) for t in tests).encode()
    with tempfile.TemporaryDirectory(dir=work) as tmp:
        d = Path(tmp)
        for name in ("side.rs", "construct.rs", "fixtures.rs"):
            (d/name).write_bytes((here/name).read_bytes())
        subprocess.run(model, cwd=d, check=True)
        rust = subprocess.check_output([d/"fixtures"], input=raw_input)
    lines = rust.decode().splitlines()
    check(len(lines) == len(tests)*3, "Rust case count")
    result = dict(columns="taker_side maker_shares taker_shares bid margin_mask taker_limit price",
                  cases=tests, input_sha256=digest(raw_input), rust_sha256=digest(rust),
                  projections=lines[:len(tests)], paths=[])
    for owner, rec in enumerate(records):
        cpu = Step(image,owner,rec)
        ref = lines[owner*len(tests):(owner+1)*len(tests)]
        check(ref==result["projections"], "Rust owner disagreement")
        pairs, samples = [], []
        releases = clones = drops = 0
        for i, case in enumerate(tests):
            line = cpu.probe(case)
            check(line==ref[i], f"{cpu.step_start:#x} case {i}: {line} != {ref[i]}")
            pairs.append(line)
            releases += len(cpu.released)
            clones += len(cpu.allocations)
            drops += cpu.drops
            if i in (39,46,119,121):
                samples.append(dict(case=i, records=cpu.raw, copies=cpu.copies, released=cpu.released))
        negative = controls(image,owner,rec,tests,ref)
        start, end = image.exact_fde(cpu.builder)
        path = dict(step=cpu.step_start, side=cpu.builder, rows=len(pairs),
                    instructions_seen=len([a for a in cpu.seen if start<=a<end]),
                    steps=cpu.steps, releases=releases, clones=clones, discarded_errors=drops,
                    samples=samples, controls=negative,
                    projection_sha256=digest(("\n".join(pairs)+"\n").encode()))
        result["paths"].append(path)
        print(f"{cpu.step_start:#x}  {len(pairs)} projections agree  {clones} nonempty clones  "
              f"{releases} releases  {drops} priority errors  {len(negative)} controls detected")
    return result
