"""RE-010. Account preparation and restoration around placement in #115."""
import argparse
from collections import Counter
from dataclasses import dataclass
import importlib.util
import json
from pathlib import Path
import random
import struct
import subprocess
import sys

HERE = Path(__file__).resolve().parent
SOURCE = HERE.parent/"RE-010-node115-exchange-perp-orders"/"verify.py"
spec = importlib.util.spec_from_file_location("perp_cases", SOURCE)
p = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = p
spec.loader.exec_module(p)
x, ROOT, WORK, OUT = p.x, p.ROOT, p.WORK, p.WORK/"placement-accounts"
require, digest, blob = p.require, p.digest, p.blob
TARGET = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
require(TARGET == p.TARGET, "node #115")
STATE, ARG, USER, ROWS, RESULT = p.STATE, p.ARG, p.USER, p.ROWS, p.RESULT
# Wrapper -> state shift, next wrapper, operation, trailing event processing.
PATHS = {
    0x2c3a010:(0,0x2c3cb80,0x23ea310,0x2419810),
    0x5593810:(0,0x559c760,0x58fc770,0x593a7a0),
    0x5591630:(0xb70,0x559d110,0x5900070,0x593b2f0),
    0x22e7ad0:(0,0x2c3b470,0x22e8390,0),
    0x5af0be0:(0,0x5591ce0,0x5af3990,0),
    0x5af0760:(0xb70,0x558bb80,0x5af2180,0),
}
SLOTS = {0x64e5130:0x420bdc0,0x64e71a8:0x64fd9b0,0x64e7b20:0x446b370,
         0x64e7178:0x447c3b0,0x64e4ea8:0x4524e40,0x64df480:0x6355830,
         0x64df4a0:0x635de30,0x64e7188:0x5962380,0x64e6120:0x43bbcd0,
         0x64df6e8:0x141e3a0}
REAL = {v[1] for v in PATHS.values()} | {
    0x2a8a770,0x4ef4480,0x239e390,0x26f7eb0,0x26f6ff0,0x2b6e540,0x4ef4560,
    0x2b41610,0x4ecead0,0x4ef46d0,0x582c0a0,0x420bdc0,0x446b370,0x2bb33a0,0x547e210,0x547ddf0,
    0x2a88af0,0x5588d90,0x5588f30,0x2a84990,0x55817e0,0x5581cb0,
    0x2a88380,0x5588670,0x55883a0,0x2a83ef0,0x5580d10,0x55806e0,0x5588940,
    0x4556410,0x45584b0,0x2a84e60,0x5582180,0x5585290,0x2a83e50,0x54e1260,0x54e11c0,
}
MAX = (1<<64)-1
OK = 0x1a2
ADDRESS = bytes(range(20))
MODE,WIN,CTRL,DEX,MARKETS,BOOK,PAIRS,TAG,EXTRA,SPOT,COINS,LEGS,BUF = [STATE+i for i in (
    0x6000,0x6200,0x6800,0x7000,0x8000,0x8500,0x9000,0x9100,0x9200,0x9400,0x9500,0x9800,0xa000)]


@dataclass(frozen=True)
class Fixture:
    mode:int = 0
    slot:int = 1
    quote:int = 0
    side:int = 0
    flags:int = 4
    enabled_after:int = 1
    error:int = 0
    depth:int = 5
    count:int = 2
    now:int = 25
    first:int = 10
    second:int = 10
    moves:int = 3
    free:int = 1109
    cap:int = -1
    used:int = 0
    main:int = 4
    named:int = 7
    fail:int = 0

    def line(self):
        return " ".join(map(str,vars(self).values()))


def put(m,addr,*words):
    for i,v in enumerate(words):
        m.write(addr+8*i,8,v)


class Replay:
    def __init__(self,image,patches=None):
        self.cpu = c = x.Machine(image,patches)
        self.mem = m = c.memory
        c.real = REAL
        m.statics.update(SLOTS)
        m.statics.update({0x64fd9f0:0,0x64fd9a8:0,0x64fdaf8:0,0x64fb8e8:0,0x64df508:0x64df508})
        self.hashes = {}

        def user(addr):
            require(m.bytes_at(addr,20)==ADDRESS,"original key")

        def malloc(n):
            at = self.top
            self.top += (n+15)&-16
            require(self.top<=BUF+0x5000,"reserve")
            return at

        def grow(cpu):
            ptr = cpu.regs[x.RDI]
            require(m.read(ptr,8)==0,"grow")
            put(m,ptr,4,malloc(32))

        def group(cpu):
            r=cpu.regs
            at = r[x.RSI]
            require(r[x.RDX]==2,"group")
            if not m.read(at,8):
                row = malloc(32)
                put(m,at,1,row,0,1)
                put(m,row,2,4,malloc(32),0)
            put(m,r[x.RDI],m.read(at+8,8)+8)

        def transfer(cpu):
            out,state,index,key,direction,amount = (cpu.regs[i] for i in (x.RDI,x.RSI,x.RDX,x.RCX,x.R8,x.R9))
            user(key)
            require(state==STATE and index<2 and direction<2,"leg")
            self.trace.append(f"t{index}.{direction}.{amount}")
            self.transfers += 1
            m.write(out,2,0x156 if self.f.fail==self.transfers else OK)

        def risk(cpu):
            index,rem = divmod(cpu.regs[x.RDI]-DEX,0x510)
            user(cpu.regs[x.RSI])
            require(index<2 and rem==0 and cpu.regs[x.RDX]==4,"risk")
            self.trace.append(f"r{index}")
            cpu.regs[x.RAX] = (self.f.main,self.f.named)[index]&MAX
            cpu.regs[x.RDX],cpu.keep_rdx=0,True

        def execute(cpu):
            out,b,row,d,e,k = (cpu.regs[i] for i in (x.RDI,x.RSI,x.RDX,x.RCX,x.R8,x.R9))
            if self.perp:
                user(d)
                require(k==STATE and b==BOOK,"perp")
            else:
                user(row)
                require(e==STATE and k==0,"spot")
                row=b
            require(m.bytes_at(row,72)==m.bytes_at(ROWS,72),"prepared order")
            self.trace.append(f"x{m.read(STATE+0x58,8)}")
            m.write(self.core+0x42af,1,self.f.enabled_after)
            m.put_bytes(out,bytes(88 if self.perp else 112))
            if self.perp:
                if self.f.error:
                    put(m,out,p.LIMIT,p.LIMIT|9)
                else:
                    put(m,out+0x38,77)
            else:
                m.write(out,2,0x64 if self.f.error else OK)
                put(m,out+8,11 if self.f.error else 0)
                put(m,out+64,77)

        def finish(cpu):
            require(m.read(cpu.regs[x.RDI]+16,8)==0 and cpu.regs[x.RSI]==self.f.slot,"empty events")

        def ret(v):
            return lambda cpu:cpu.regs.__setitem__(x.RAX,v)

        def drop(cpu):
            pass

        c.calls = {0x44e0810:drop,0x42320d0:drop,0x2aae850:drop,0x2c94f00:drop,0x5630000:drop,
                   0x24cd450:ret(1),0x57f8ff0:ret(1),0x4716cc0:ret(SPOT),
                   0x2dba5e0:group,0x2422040:lambda c:ret(m.read(c.regs[x.RDI],8))(c),
                   0x2dc4cf0:lambda c:m.write(c.regs[x.RDI],8,p.LIMIT)}
        c.calls.update({a:c.calls[b] for a,b in [(0x4dc9640,0x2dba5e0),(0x4da5520,0x2422040),(0x4dd7d50,0x2dc4cf0)]})
        c.calls.update({a:transfer for a in (0x2a82ea0,0x54df920,0x54e03e0)})
        for _,_,operation,post in PATHS.values():
            c.calls[operation] = execute
            if post: c.calls[post]=finish
        c.slots = {0x447c3b0:risk,0x4524e40:drop,0x6355830:lambda c:ret(malloc(c.regs[x.RDI]))(c),
                   0x635de30:drop,0x5962380:grow,0x43bbcd0:grow,
                   0x141e3a0:lambda c:m.put_bytes(c.regs[x.RDI],bytes(24)),
                   0x64df508:lambda c:m.copy(c.regs[x.RDI],c.regs[x.RSI],c.regs[x.RDX])}

    def run(self,entry,f):
        c,m = self.cpu,self.mem
        shift,_,_,post = PATHS[entry]
        self.top,self.trace,self.transfers,self.f,self.perp = BUF,[],0,f,bool(post)
        core = self.core = STATE+shift
        m.reset(0xf000)
        m.put_bytes(STATE,bytes(0xf000))
        m.put_bytes(USER,ADDRESS)
        put(m,STATE+0x58,f.depth)
        put(m,STATE+0x60,0xf6401a|(f.now<<32),0)
        put(m,STATE+0x728,1000,f.first,60000,f.second)
        m.write(STATE+0x7b8,2,(f.flags&1)|((f.flags&2)<<7))
        m.write(core+0x42af,1,(f.flags>>2)&1)
        put(m,core+0x968,1,MODE,1)
        m.put_bytes(MODE+0x48,ADDRESS)
        m.write(MODE+8+0x3c,1,f.mode)
        fn = 0x2b6e540 if entry in (0x2c3a010,0x22e7ad0) else 0x4ef4560
        if fn not in self.hashes:
            self.hashes[fn] = c.run(fn,{x.RDI:3,x.RSI:5,x.RDX:USER})
        h = self.hashes[fn]
        tags = bytearray([255])*16
        tags[h&15] = h>>57
        m.put_bytes(CTRL,tags+tags)
        put(m,core+0x9b0,4,WIN,1,CTRL,15,13,1,3,5)
        put(m,WIN+0xc8,h)
        m.put_bytes(WIN+0xd0,ADDRESS)
        put(m,WIN,f.count,0xf6401a|(25<<32),0,f.count,0xf6401a|(25<<32),0,f.count,f.moves)
        put(m,core+0xaa8,f.count,f.moves)
        put(m,core+0x7c0,2,DEX,2)
        for i in range(2):
            at=DEX+0x510*i
            put(m,at+0x50,i,f.quote if i else 0)
            put(m,at+0x378,p.LIMIT if f.cap<0 else 0)
            put(m,at+0x488,f.cap)
            put(m,at+0x4a8,f.used)
        put(m,core+0x3ac0,2,MARKETS,2)
        put(m,MARKETS+0x200*f.slot,1,BOOK,1)
        put(m,STATE+0x90,1,PAIRS,1)
        put(m,PAIRS,1,f.quote)
        put(m,SPOT,2,COINS,0,2)
        for i in range(2):
            put(m,COINS+32*i,i,f.free+5,5)
        put(m,STATE+0x6c8,2,LEGS,0,0)
        put(m,ROWS,1,7,2,0x200,300,f.slot*10000 if post else 0,f.side)
        put(m,ROWS+72,p.LIMIT)
        put(m,TAG-8,f.slot*10000,2)
        put(m,ROWS+0xa8,TAG-8,USER)
        if self.perp:
            c.run(entry,{x.RDI:RESULT,x.RSI:STATE,x.RDX:USER,x.RCX:0,x.R8:f.slot,x.R9:TAG},(ROWS,))
            out=RESULT+16
        else:
            put(m,EXTRA,p.LIMIT)
            c.run(entry,{x.RDI:RESULT,x.RSI:ROWS,x.RDX:USER,x.RCX:EXTRA,x.R8:STATE})
            out=RESULT
        status=m.read(out,2)
        payload=m.read(out+64,8) if status==OK else 0
        if status==0xc8:
            payload=f"{m.read(out+4,4)}.{m.read(out+8,8)}"
        elif status==0x64:
            payload=m.read(out+8,8)
        words = [status,payload,m.read(STATE+0x58,8),m.read(core+0xaa8,8),m.read(core+0xab0,8)]
        words.extend(m.read(WIN+offset,8) for offset in (0,8,24,32,48,56))
        return " ".join(map(str,[*words,*self.trace]))


def cases(perp):
    yield Fixture()
    yield Fixture(mode=2)
    yield Fixture(mode=2,quote=1,error=1)
    yield Fixture(mode=3,first=1,second=1)
    yield Fixture(mode=3)
    yield Fixture(mode=4)
    yield Fixture(mode=2,enabled_after=0)
    yield Fixture(mode=4,flags=1)
    yield Fixture(mode=3,flags=2)
    yield Fixture(mode=3,first=1,second=4)
    yield Fixture(mode=4,first=4,second=1,error=1,depth=MAX,moves=MAX)
    yield Fixture(mode=2,fail=1)
    yield Fixture(mode=2,fail=2)
    yield Fixture(mode=2,fail=4,cap=2)
    yield Fixture(mode=2,cap=2,used=2)
    yield Fixture(mode=3,now=60,first=1,second=1)
    for mode in range(5):
        for flags in range(8):
            for slot in range(2):
                for quote in range(2):
                    for error in [0,1]:
                        yield Fixture(mode=mode,slot=slot,quote=quote,flags=flags,error=error,
                                      side=error,enabled_after=1-error)
    rng=random.Random(0x2c3a010)
    for _ in range(780):
        count=rng.choice([0,1,2,3,MAX-1,MAX])
        yield Fixture(mode=rng.choice([0,1,2,2,3,3,4,4]),slot=rng.randrange(2),
                      quote=rng.randrange(2),flags=rng.choice([0,4,4,rng.randrange(8)]),
                      side=rng.randrange(2),error=rng.randrange(2),enabled_after=rng.randrange(2),
                      depth=rng.choice([0,1,MAX-1,MAX]),count=count,now=rng.choice([0,25,26,60,86399]),
                      first=rng.choice([0,count,3,MAX]),second=rng.choice([0,1,3,MAX]),
                      moves=rng.choice([0,MAX,MAX-1,10]),free=rng.choice([0,99,100,101,1700]),
                      cap=rng.choice([-1,0,2,5,100]),used=rng.randint(-2,8),
                      main=rng.choice([-2,0,3,10]),named=rng.choice([-3,0,5,100]),fail=rng.randrange(6))


def target(image):
    OUT.mkdir(exist_ok=True,parents=True)
    result = dict(sha256=TARGET,paths={})
    expected = {}
    observed = set()
    for entry,vs in PATHS.items():
        perp = bool(vs[-1])
        name = "perp" if perp else "spot"
        tasks = list(cases(perp))
        raw = "".join(f.line()+"\n" for f in tasks).encode()
        (OUT/f"{name}.inputs").write_bytes(raw)
        r = Replay(image)
        replies = []
        for i,f in enumerate(tasks):
            try:
                replies.append(r.run(entry,f))
            except Exception:
                print(hex(entry),i,f,[hex(a) for a in list(r.cpu.cache)[-6:]],flush=True)
                raise
        observed.update(r.cpu.cache)
        data = "".join(row+"\n" for row in replies).encode()
        (OUT/f"{entry:x}.target").write_bytes(data)
        counts = Counter(int(row.split()[0]) for row in replies)
        result["paths"][hex(entry)] = dict(statuses=sorted(counts.items()),sha256=digest(data),
            inputs=digest(raw),steps=r.cpu.steps,fixtures=len(tasks))
        print(hex(entry),len(tasks),dict(counts),flush=True)
        if name in expected:
            for i,(a,b) in enumerate(zip(expected[name],replies,strict=True)):
                require(a==b,f"case {i}: layouts differ {a} vs {b}")
        expected[name] = replies
    require(REAL <= observed, f"unreached helpers {list(map(hex, REAL-observed))}")
    result["functions"] = {}
    for addr in sorted(observed & (REAL | PATHS.keys())):
        start,end = image.exact_fde(addr)
        result["functions"][hex(addr)] = dict(end=hex(end),sha256=digest(blob(image,start,end-start)))
    return result,expected


def compare(expected):
    lib = WORK/"build/release"
    subprocess.run(["cargo", "+1.95.0", "build", "--locked", "--offline", "--release", "-j3",
                    "--manifest-path", "src/exchange/Cargo.toml", "--target-dir", lib.parent],
                   cwd=ROOT, check=True)
    binary = OUT/"compare"
    subprocess.run(["rustc", "+1.95.0", "--edition=2021", "-O", "--extern",
                    f"exchange={lib}/libexchange.rlib", "-L", f"dependency={lib}/deps",
                    HERE/"compare.rs", "-o", binary], check=True)
    return {name: run(binary,name,rows) for name,rows in expected.items()}


def run(binary,name,expected):
    actual = subprocess.check_output([binary,name],input=(OUT/f"{name}.inputs").read_bytes())
    (OUT/f"{name}.rust").write_bytes(actual)
    for i, (a, b) in enumerate(zip(actual.decode().splitlines(), expected, strict=True)):
        require(a == b, f"case {i}: Rust {a}, target {b}")
    return digest(actual)


def bindings(image):
    require(all(image.relative()[s] == addr for s,addr in SLOTS.items()), "slot mismatch")
    # Placement-gate callers, inner operations and compensation on a rejected credit.
    sites = [
        (0x2c6a640,0x2c6a905,0x2c3a010),(0x55f7090,0x55f7355,0x5593810),
        (0x55f7e00,0x55f80c5,0x5591630),(0x2c6b3b0,0x2c6b675,0x22e7ad0),
        (0x55f9290,0x55f9555,0x5af0be0),(0x55f8b70,0x55f8e35,0x5af0760),
        (0x2a83ef0,0x2a846be,0x2a83e50),(0x5580d10,0x5581509,0x54e1260),
        (0x55806e0,0x5580bc1,0x54e11c0),
    ]
    calls = {
        0x2c3a010:(0x2c3a132,0x2c3a188,0x2c3a349),
        0x5593810:(0x55939de,0x5593a37,0x5593bcc),
        0x5591630:(0x55917fe,0x5591857,0x55919ec),
        0x22e7ad0:(0x2c3b675,0x2c3b7c0,0x2c3ba8c),
        0x5af0be0:(0x5591fa5,0x55920e8,0x559235d),
        0x5af0760:(0x558be45,0x558bf88,0x558c1fd),
    }
    for entry,(_,inner,operation,post) in PATHS.items():
        if post:
            sites.extend([(inner,inner+0x1a1,operation),(inner,inner+0x1db,post)])
        else:
            sites.append((entry,entry+0x193,inner))
        sites.extend((entry if post else inner,pc,inner if post else operation) for pc in calls[entry])
    edges = []
    for parent,pc,dest in sites:
        require(image.fde(pc)[0]==parent, f"caller {pc:#x}")
        raw = blob(image,pc,5)
        require(raw[0]==0xe8 and pc+5+struct.unpack("<i",raw[1:])[0]==dest,f"edge {pc:#x}")
        edges.append([hex(parent),hex(pc),raw.hex(),hex(dest)])
    return dict(edges=edges,slots={hex(k):hex(v) for k,v in SLOTS.items()})


def controls(image,expected):
    records = []
    for entry,mode4,mode2,inc,enabled,restore in [
        (0x2c3a010,0x2c3a059,0x2c3a173,0x2c3cb9d,0x2c3a356,0x2a83e53),
        (0x5593810,0x559387f,0x5593a22,0x559c77d,0x5593bd9,0x54e1263),
        (0x5591630,0x559169f,0x5591842,0x559d12d,0x55919f9,0x54e11c3),
        (0x22e7ad0,0x2c3b4ca,0x2c3b6d3,0x2c3b6e0,0,0),
        (0x5af0be0,0x5591d64,0x5592001,0x559201c,0,0),
        (0x5af0760,0x558bc04,0x558bea1,0x558bebc,0,0),
    ]:
        perp = bool(PATHS[entry][-1])
        outputs = expected["perp" if perp else "spot"]
        tasks = list(cases(perp))
        opcode = 0xc2 if inc in (0x559201c,0x558bebc) else 0xc0
        tests = [(mode4,7,4,3),(mode2,4,2,3),(inc,0,opcode,opcode+8),(0x420bf8e,3,0x96,0x97)]
        if perp:
            tests.extend([(enabled,6,1,0),(restore,12,1,0),(PATHS[entry][1]+0x286,2,0xc8,0xc7)])
        else:
            tests.append((entry+0xb2,4,1,0))
        for pc,i,old,new in tests:
            require(blob(image,pc,1)[0]==old, f"mutation source {pc:#x} {blob(image,pc,1).hex()}")
            changed = Replay(image,{pc:new}).run(entry,tasks[i])
            require(changed != outputs[i], f"undetected {pc:#x} {changed}")
            records.append(dict(entry=hex(entry),at=hex(pc),index=i,original=old,
                                replacement=new,before=outputs[i],after=changed))
    return records


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--save", action="store_true")
    args = parser.parse_args()
    image = p.load()
    checked = bindings(image)
    result, expected = target(image)
    result.update(checked)
    result["rust"] = compare(expected)
    result["mutations"] = controls(image,expected)
    print(TARGET, sum(v["fixtures"] for v in result["paths"].values()),
          "matches,", len(result["mutations"]), "changes detected")
    path = HERE/"records.json"
    body = json.dumps(result,sort_keys=True,indent=2)+"\n"
    if args.save:
        path.write_text(body, encoding="utf-8")
    else:
        require(body==path.read_text(encoding="utf-8"),"replay drift")


if __name__=="__main__":
    main()
