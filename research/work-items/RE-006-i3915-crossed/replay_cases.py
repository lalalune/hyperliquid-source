"""Static interpretation of #115 RE-006 invocations. No native node execution.
Uses the existing MIT whole-match world for valid resting book prefixes.
"""
import collections
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "RE-006-node115-whole-match-call"))
import replay as r

x = r.x
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
LIMIT, MAX = 1 << 63, (1 << 64) - 1
# Parent, indexed-iteration driver, slot closure. Normalize only PC labels
# used to identify observation sites. No instruction bytes are rewritten.
FAMILIES = (
    (0x58e74c0, 0x5b5bde0, 0x5943850),
    (0x58e8970, 0x5b5bc90, 0x5943160),
    (0x23d4790, 0x29f9b70, 0x24261d0),
    (0x23d76c0, 0x29fa7c0, 0x24269b0),
)
SHAPES = ((0x58e74c0, 5288, 0x5943160, 1772), (0x23d4790, 12076, 0x24261d0, 2012))
# Offsets derived from disassembly. Each triple covers +0x40, +0x30 and Vec
# for slab orders, +0x20, +0x10 and Vec for state entries, respectively.
SLOT = (0x59431f1, 0x5943401, 0x594365d, 0x242625f, 0x24264ad, 0x2426763)
STATE = (0x58e78de, 0x58e7b21, 0x58e7d8e, 0x23d506f, 0x23d53ce, 0x23d576b)
MISS = (0x594320e, 0x594342c, 0x5943668, 0x24262af, 0x242650e, 0x24267c0,
        0x58e7900, 0x58e7b40, 0x58e7d99, 0x23d508f, 0x23d53ee, 0x23d5781)
OWNER = (0x5943346, 0x5943566, 0x59437a8, 0x24263f6, 0x2426656, 0x24268f8,
         0x58e7a3d, 0x58e7c78, 0x58e7ee2, 0x23d52cf, 0x23d562f, 0x23d59af)


class Stop(Exception):
    pass


class Probe(r.World):
    enabled = False

    def step(self, row):
        if not self.enabled:
            return super().step(row)
        pc = row.va
        if pc in self.parent:
            pc -= self.delta
        elif pc in self.callback:
            pc -= self.shift
        g = self.regs
        sp = g[x.RSP]
        emit = self.events.append
        if row.va == self.driver:
            self.drives += 1
        if pc in (0x58e7515, 0x23d47ee):
            emit(f"best={g[x.RAX]}/{g[x.RCX]}")
        elif pc in (0x58e893b, 0x23d7598):
            assert g[x.RDI] == 0x43f060
            assert g[x.RDX] == (0x642f888 if self.large else 0x64b6540)
            raise Stop("cross")
        elif pc in (0x5943160, 0x24261d0):
            assert self.q(self.q(g[x.RDI])) == self.B
            assert g[x.RDX] == g[x.RSI] + 8
            emit(f"index={self.q(g[x.RSI])}/{self.q(g[x.RDX])}")
        elif pc in SLOT or pc in STATE:
            self.hits.add(pc)
            source = "o" if pc in SLOT else "t"
            where = 0x30 if source == "o" else 0x130 if self.large else 0x50
            owner = self.b(sp+where, 20)
            assert owner == owner[:1] * 20
            oid = self.q(sp+(8 if source=="o" else 0xd0)) if self.large else g[x.RSI]
            self.lookup = owner[0],oid
            emit(f"{source}{owner[0]}:{oid}")
        elif pc in MISS:
            self.hits.add(pc)
            emit("user")
        elif pc in OWNER:
            self.hits.add(pc)
            regs = (x.R12,x.R12,x.RBP,x.R15,x.R15,x.R13,x.R15,x.R15,x.R15,x.RBX,x.RBX,x.RBX)
            assert g[regs[OWNER.index(pc)]] == self.states[self.lookup[0]]
            emit("trigger")
        elif pc in (0x57fbf50,0x24c68e0):
            assert g[x.RDI] == self.states[self.lookup[0]] + 0x20
            assert self.q(g[x.RSI]) == self.lookup[1]
            self.inner_search += 1
        elif pc in (0x58e7fed, 0x23d5abd):
            self.in_slab = True
            emit("#"+str(self.q(g[x.RBP if self.large else x.RBX]-0x20)))
        elif pc in (0x58e7fbc, 0x23d5a8f) and self.in_slab:
            self.in_slab = False
            emit("+"+str(g[x.RAX]))
        elif pc in (0x58e8235, 0x58e8495, 0x23d5e24, 0x23d6214):
            emit("@"+str(self.q(g[x.RAX]+0xf0)))
        elif pc in (0x58e825a, 0x58e84ba, 0x58e8290, 0x58e84f0,
                    0x23d5e49, 0x23d6239, 0x23d5ea0, 0x23d6290):
            emit("+"+str(g[x.RAX]))
        elif pc in (0x58e8007, 0x58e8279, 0x58e84d9, 0x23d5ad2, 0x23d5e69, 0x23d6260):
            slab = pc in (0x58e8007, 0x23d5ad2)
            loc = 0x642f7f8 if self.large else 0x64b64b0 if slab else 0x64a34d8
            assert (g[x.RDI],g[x.RSI]) == (0,loc)
            emit("slab-overflow" if slab else "level-overflow")
            # Model only the returning notification boundary and its clobbers.
            self.stub(lambda c: None)
            return row.next
        elif pc == 0x518f240:
            assert not self.large
            a, asset, side, key, orders = (g[i] for i in (x.RDI,x.RSI,x.RDX,x.RCX,x.R8))
            assert (asset,orders) == (self.q(self.B+0x110), self.B+0x80)
            assert self.levels[a] == (side, key)
            self.checked.append(a)
        elif pc in (0x518f7c0, 0x23d6b54, 0x23d7404):
            self.cursor = True
            emit("~"+str(self.q(g[x.RCX]+0xf0)))
        elif pc in (0x58e85c8, 0x518f807, 0x23d747b):
            assert g[x.R8] == (0x642f9c8 if self.large else 0x64a3508)
            raise Stop("cursor-negative" if self.cursor else "negative")
        return super().step(row)

    def run_case(self, i, mode):
        self.large = i >= 2
        entry, self.driver, callback = FAMILIES[i]
        origin, size, cb_origin, cb_size = SHAPES[self.large]
        self.parent, self.callback = range(entry,entry+size), range(callback,callback+cb_size)
        self.delta, self.shift = entry-origin, callback-cb_origin
        self.levels = {a: (side,key & MAX) for side in (0,1)
                       for key,a in self.level_rows(self.B+0xa8+0x20*side)}
        self.cursor = self.in_slab = False
        self.events, self.checked, self.drives = [], [], 0
        self.enabled = True
        view = self.b(self.B,self.top-self.B)
        result = "return"
        try:
            self.call(entry, (self.B,mode))
        except Stop as end:
            result = str(end)
        finally:
            self.enabled = False
        if mode and result == "return" and not self.large:
            assert self.checked == list(self.levels)
        if mode and result != "cross":
            assert self.drives == 1
        else:
            assert self.drives == 0
        assert view == self.b(self.B,len(view))
        return " ".join([*self.events,result])


def links(w, at, ids):
    a, b, *vec = ids
    data = w.zero(8*len(vec)) if vec else 8
    w.words(at,int(a!=0),a,int(b!=0),b,len(vec),data,len(vec))
    w.words(data,*vec)


def attach(w, users, trees):
    """Force either wrapped rings or shallow B-tree nodes to exercise both paths."""
    def entries(at, rows, outer):
        n = len(rows)
        if not n:
            w.ring(at)
            return
        tree = trees & (1 if outer else 2)
        if tree:
            assert n<=11
            node = w.zero(0x4b0 if outer else 0x9b0)
            w.words(at,LIMIT,node,0,n)
            w.memory.write(node+(0x4ae if outer else 0x9aa),2,n)
        else:
            stride = 0x70 if outer else 0xe0
            data = w.zero((n+1)*stride)
            w.words(at,n+1,data,n,n)
        for i,(k,v) in enumerate(sorted(rows.items())):
            if tree:
                key = node+(0x3d0+20*i if outer else 8+8*i)
                value = node+(8+0x58*i if outer else 0x60+0xd8*i)
            else:
                key = data+((n+i)%(n+1))*stride
                value = key+(0x18 if outer else 8)
            if outer:
                w.memory.put_bytes(key,bytes([k])*20)
                w.states[k] = value
                w.ring(value)
                entries(value+0x20,v,False)
            else:
                w.words(key,k)
                tag, *kids = v
                w.words(value,tag)
                links(w,value+0x10+8*(tag==2),kids)
    w.states = {}
    entries(w.B+0xe8,users,True)


image = x.load_image(expected=SHA)
print(HERE.name, SHA)
for i,(parent,driver,closure) in enumerate(FAMILIES):
    _,size,_,cs = SHAPES[i>=2]
    assert image.exact_fde(parent) == (parent,parent+size)
    assert image.exact_fde(closure) == (closure,closure+cs)
    print(f"parent {parent:#x}+{size} driver {driver:#x} closure {closure:#x}+{cs}")
w = Probe(image)
w.hits = set()
w.inner_search = 0
worker, registry = w.zero(0x120), w.zero(0x220)
w.words(r.THREAD-0x488,worker)
w.words(worker+0x110,registry)
A, B = bytes([1])*20,bytes([2])*20
cases = []
commands = []
counts = collections.Counter()


def case(name, n, *edits, mode=1, trees=0):
    w.build([A,B])
    commands.append("reset")
    def command(*args):
        commands.append(" ".join(map(str,args)))
    for i in range(n):
        side, price, size = i%2, (50000 if i%2 else 49999), 500+100*i
        if i>=6:
            price += 1 if side else -1
        command("rest",side+1,side,price,size)
        w.place([A,B][side],side,price,size)
    assert w.q(w.B+0x90) == w.q(w.B+0x10) == n
    slab = w.q(w.B+0x88)
    users = {}
    for op,*args in edits:
        if op == "trigger":
            owner,oid,tag,*kids = args
            users.setdefault(owner,{})[oid] = [tag,*kids]
            command(op,owner,oid,*kids)
            continue
        command(op,*args)
        if op == "remove-index":
            w.index_map(w.B,False)
            continue
        i,*rest = args
        addr = slab+i*0x110
        if op == "links":
            links(w,addr+0x30,rest)
        elif op == "state":
            users.setdefault(i,{})
        elif op == "slot":
            w.words(w.q(w.B+8)+i*24+16,*rest)
        elif op == "free":
            w.words(addr,2)
        elif op in ("size","px"):
            w.words(addr+(0xe0 if op=="size" else 0xb0),*rest)
        elif op == "cut":
            w.words(addr+0x18,n)
        else:
            key,level = w.level_rows(w.B+0xa8+0x20*i)[0]
            if op == "key":
                assert w.s(level-8)==key
                w.words(level-8,*rest if i else [-rest[0]])
            else:
                w.words(level+{"head":8,"cursor":0x28}[op],*rest)
    attach(w,users,trees)
    # A single thread for 0/1 row. Zero is a synthetic branch input for
    # deterministic multi-row coverage of the same unsplit slice loop.
    w.words(registry+0x208,int(w.q(w.B+0x10)<=1))
    command("run",mode)
    observed = []
    for i in range(4):
        try:
            observed.append(w.run_case(i,mode))
        except Exception:
            print("failed",name,i,w.events,w.back())
            raise
        counts["level entries"] += len(w.checked)
        counts["driver calls"] += w.drives
        counts["closure calls"] += sum(e.startswith("index=") for e in w.events)
    assert len(set(observed))==1,(name,observed)
    cases.append((name,observed[0]))
    print(name,observed[0])


t1 = ("trigger",1,201,0,200,100,301,201)
t2 = ("trigger",1,200,2,100,202,100,200,202)
t3 = ("trigger",2,301,1,301,100,200)
live = ("links",0,201,100,100,301,200,999)
case("empty",0)
case("plain",1)
case("owner-absent",1,("links",0,300,202,201,202))
case("owner-empty",1,("state",1),("links",0,300,202,201,202))
case("singleton",1,live,t1)
case("slot-oob",1,live,("slot",0,1),t1)
case("tombstone",1,live,("free",0),t1)
case("no-index",1,live,("remove-index",),t1)
case("triggers-only",0,t1,t2,t3)
for form in range(4):
    case(f"mixed-{form}",1,live,t1,t2,t3,trees=form)
case("locked",2,("key",1,49999))
case("disabled",2,("key",1,49999),mode=0)
case("inverted",2,("key",1,49998))
case("zero-ask",2,("key",1,0))
case("zero-bid",2,("key",0,0))
case("mixed-index",2,live,("links",1,301,101,100,200,301),t1,t2,t3)
case("remapped",2,live,("slot",1,0),t1,t2,t3)
case("wrong-owner",1,live,t3)
case("ties",8,mode=0xffffffff)
case("negative-bid",4,("px",2,LIMIT))
case("negative-ask",4,("px",3,MAX))
case("signed-max",4,("px",1,LIMIT-1))
case("exact-max",2,("size",0,MAX-600))
case("sum-only",2,("size",0,MAX-599))
case("bid-overflow",6,("size",0,MAX))
case("ask-overflow",6,("size",1,MAX-799))
case("invalid-next",6,("cut",0),("px",2,MAX))
case("invalid-level-head",6,("head",1,6),("px",1,MAX))
case("late-cursor",6,("cursor",0,4))
case("cursor-only",6,("cursor",0,4),("cut",0),("px",4,MAX))
case("vacant-next",6,("free",2),("px",4,MAX))
case("duplicate-child",2,("links",0,0,0,200,200,100,200),t2)
case("zero-in-vector",1,("links",0,0,0,0,MAX),("trigger",1,0,2,0,0,0))
case("opposite-owner",2,("links",0,201,101,100,101),("links",1,100,101,100),t1)
case("unindexed-owner",2,("remove-index",),t1,t2,t3,trees=3)
case("mixed-many",8,live,t1,t2,t3,trees=3)
case("all-links",2,("links",0,201,202,203,100),t1,t2,t3)
out = subprocess.run([sys.argv[1]], input="\n".join(commands)+"\n",
                     text=True,stdout=subprocess.PIPE,check=True).stdout.splitlines()
for (name,actual), model in zip(cases,out,strict=True):
    assert actual==model.strip(),(name,actual,model)
assert w.hits == set(SLOT+STATE+MISS+OWNER), sorted(hex(a) for a in set(SLOT+STATE+MISS+OWNER)-w.hits)
print(f"{len(cases)} traces x 4 target invocations agree with Rust")
print(dict(counts), "link observation sites", len(w.hits))

print("inner ring probes verified",w.inner_search)

# Flip only one branch in this interpreter's private instruction fetch.
# All four roots still have the all-links fixture installed.
for i,(parent,driver,callback) in enumerate(FAMILIES):
    large = i >= 2
    origin,_,cb_origin,_ = SHAPES[large]
    tests = (
        (callback-cb_origin+(0x2426234 if large else 0x59431c3),1,0x85),
        (parent-origin+(0x23d503c if large else 0x58e78b3),1,0x85),
        (parent-origin+(0x23d5abb if large else 0x58e7feb),0,0x74),
        (parent-origin+(0x23d5e2c if large else 0x58e823d),1,0x88),
        (parent-origin+0x23d6b5c,1,0x88) if large else (0x518f7c8,0,0x78),
        (parent-origin+(0x23d47ff if large else 0x58e7526),1,0x84),
    )
    good = out[-1].strip()
    for pc,off,old in tests:
        assert w.read_code(pc,off+1)[off]==old
        original = w.cache.pop(pc)
        w.patches[pc+off] = old^1
        try:
            corrupted = w.run_case(i,1)
            assert corrupted!=good
            first=next(j for j,(a,b) in enumerate(zip(corrupted.split(),good.split())) if a!=b)
            print(f"rejected {parent:#x} {pc+off:#x} {old:02x}->{old^1:02x}",
                  f"event {first} {good.split()[first]} -> {corrupted.split()[first]}")
        finally:
            del w.patches[pc+off]
            w.cache[pc] = original
        assert w.run_case(i,1)==good
print("24 private condition flips rejected and restored")
