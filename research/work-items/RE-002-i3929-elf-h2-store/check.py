"""Compare h2 store lookup twins and their users in the locked ThinLTO client."""
from bisect import bisect_right
from collections import defaultdict, Counter
from events import trace
from hashlib import sha256
from pathlib import Path
import struct
import sys

import capstone as cs
from capstone.x86 import X86_REG_RIP

sys.path.insert(0, "tools")
import unwind_compare_115 as u

if not __debug__:
    raise RuntimeError("assertions required")
assert u.SHA256 == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
print("node #115", u.SHA256)
t = u.load_target()
by_size = defaultdict(list)
for f, row in t.fdes.items():
    by_size[row["end"]-f].append(f)
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True
objects = []
symbols = defaultdict(list)
for p in sorted((Path(sys.argv[1])/"release/deps").glob("hl_hf_probe-*.rcgu.o")):
    data = p.read_bytes()
    if data[:4] != b"\x7fELF":
        continue
    o = u.Object(data)
    o.name = p.name
    objects.append(o)
    for pos, kind, s, off, size in o.syms:
        if s and size and o.text(pos):
            symbols[o.text(pos)].append((o,s,off,size))


def ref(o, rel):
    kind, i, add = rel
    assert kind in (1,2,4)
    _, _, sec, off, size = o.syms[i]
    if not sec:
        (o,sec,off,size), = symbols[o.symbol(i)]
    return o,sec,off+add+(4 if kind != 1 else 0),size


def payload(o, rel, length):
    obj, s, at, size = ref(o,rel)
    raw = obj.section(s)[at:at+length]
    assert at >= 0 and len(raw) == length and (size == 0 or size >= length), (size,length)
    return raw


def read(sec, a, n):
    off = t._offset(sec,a)
    assert t._offset(sec,a+n-1) == off+n-1
    return t.data[off:off+n]


def disp(f,k):
    return f+k+4+struct.unpack("<i",t.body(f+k,4))[0]


def slot(a):
    return int(t.slots[a],16)


def method(obj, sec, offset, size):
    if not size:
        size, = [n for _,s,off,n in obj.functions() if s==sec and off==offset]
    assert offset == 0 and len(obj.section(sec)) == size
    return obj,sec


def matched(o,s):
    b = o.section(s)
    fields = tuple((k,4) for k in sorted(o.relocations(s)))
    assert all(x[0] in (2,4,9) for x in o.relocations(s).values())
    return [f for f in by_size[len(b)] if u.same_code(b, fields, t.body(f,len(b)))]


bodies = {}
def compare(o,s,f):
    b = o.section(s)
    n = len(b)
    assert t.fdes[f]["end"] == f+n
    raw = t.body(f,n)
    fields = o.relocations(s)
    mask = {i for k in fields for i in range(k,k+4)}
    assert len(mask) == 4*len(fields) and 0 not in mask
    assert all(v[0] in (2,4,9) and 0 <= k <= n-4 for k,v in fields.items())
    diff = {i for i,(a,b1) in enumerate(zip(b,raw)) if a!=b1}
    assert diff and diff <= mask
    if f in bodies:
        assert bodies[f][0] == b
        return
    bodies[f] = b,n-len(diff),n-len(mask)
    frame = t.frame(f)
    assert not u.differences(o.frame(s,0),frame)
    lsda = frame["lsda"] or b""
    if lsda:
        assert not frame["types"] and read(".gcc_except_table",frame["lsda_va"],len(lsda))==lsda
    print("frame",hex(f),hex(frame["fde"]),hex(frame["lsda_va"] or 0),len(lsda),lsda.hex() or "-")
    print("body",hex(f),n,n-len(diff),n-len(mask),sha256(b).hexdigest(),o.name,s,
          ",".join(f"{k}/{v[0]}/{v[2]}" for k,v in sorted(fields.items())))
    assert not u.same_code(b,[(k,4) for k in sorted(fields)],bytes([raw[0]^1])+raw[1:])
    assert not u.same_code(b,[(k,4) for k in sorted(fields)],raw[:-1])


def literal(o,rel,a,n):
    data = payload(o,rel,n)
    assert read(".rodata",a,n) == data and read(".rodata",a,n) != bytes([data[0]^1])+data[1:]
    print("literal",hex(a),n,data.hex())
    return data


def table(o,rel,a,n,offsets):
    obj,s,at,_ = ref(o,rel)
    assert at == 0 and len(obj.section(s)) == n
    raw = read(".data.rel.ro",a,n)
    assert obj.section(s) == raw
    assert {k for k in range(n) if a+k in t.slots} == set(offsets) == set(obj.relocations(s))
    print("relro",hex(a),obj.name,s,raw.hex())
    for k,x in obj.relocations(s).items():
        assert x[0] == 1 and raw[k:k+8] == bytes(8)
        print("slot",hex(a+k),hex(slot(a+k)),obj.symbol(x[1]),x[2])
    return obj,obj.relocations(s)


# Use the 8-byte type name to discriminate the structurally identical Discount.
stream = set()
for mutable,got,f,line in [(False,0x64e0700,0x178ecb0,192),(True,0x64e0738,0x178ee50,203)]:
    name, = [n for n in symbols if "store..Ptr$u20$as$u20$core..ops..deref.." in n
             and ("DerefMut" in n)==mutable and n.startswith("_ZN")]
    print("lookup",hex(got),hex(f),name)
    assert slot(got)!=slot(0x64e0700 if mutable else 0x64e0738)
    assert slot(got)==f and read(".got",got,8)==bytes(8)
    o,s = method(*symbols[name][0])
    assert sorted(matched(o,s)) == [0x178ecb0,0x178ee50]
    compare(o,s,f)
    print("lookup-bytes",t.body(f,106).hex())
    r = o.relocations(s)
    assert sorted(r)==[72,84,91,102]
    assert disp(f,72)==0x178e3c0
    literal(o,r[84],disp(f,84),36)
    loc = disp(f,91)
    l,rr = table(o,r[91],loc,24,[0])
    assert struct.unpack_from("<QII",read(".data.rel.ro",loc,24),8)==(67,line,17)
    assert literal(l,rr[0],slot(loc),67).endswith(b"/h2/src/proto/streams/store.rs")
    assert read(".data.rel.ro",disp(0x178ee50 if not mutable else 0x178ecb0,91),24)!=read(".data.rel.ro",loc,24)
    panic = o.symbol(r[102][1])
    assert r[102][::2]==(9,-4) and "panic_fmt" in panic
    assert disp(f,102)==0x64df6b8 and slot(0x64df6b8)==0x1680e80
    compare(*method(*symbols[panic][0]),0x1680e80)
    debug,ds = method(*ref(o,r[72]))
    assert "StreamId" in o.symbol(r[72][1])
    compare(debug,ds,0x178e3c0)

refs = debug.relocations(ds)
shape = matched(debug,ds)
assert len(shape) == 24
for k,n in ((35,8),(82,1),(137,2),(248,2),(271,1)):
    data = literal(debug,refs[k],disp(0x178e3c0,k),n)
    if k==35:
        assert data==b"StreamId"
        stream = {a for a in shape if read(".rodata",disp(a,k),n)==data}
        other, = set(shape)-stream
        assert other==0x3713980 and read(".rodata",disp(other,k),8)==b"Discount"
        print("excluded",hex(other),hex(disp(other,k)))
for f in sorted(stream):
    compare(debug,ds,f)
    assert all(disp(f,k)==disp(0x178e3c0,k) for k in (35,82,137,203,248,271))
    assert disp(f,110)==disp(f,223) and refs[110]==refs[223]
    compare(*method(*ref(debug,refs[110])),disp(f,110))
    print("stream",hex(f),*(hex(disp(f,k)) for k in sorted(refs)))
pad = disp(0x178e3c0,203)
assert pad==0x64078f8
obj,rr = table(debug,refs[203],pad,48,[24,32,40])
for k,x in rr.items():
    assert "PadAdapter" in obj.symbol(x[1])
    a = slot(pad+k)
    impl,sec = method(*ref(obj,x))
    compare(impl,sec,a)
    if k==40:
        assert disp(a,9)==pad and disp(a,15)==0x64df6f0 and slot(0x64df6f0)==0x1680500
        assert ref(impl,impl.relocations(sec)[9])==ref(debug,refs[203])
        print("self",hex(a),impl.symbol(impl.relocations(sec)[9][1]),hex(pad),hex(disp(a,15)))

# Enumerate ff15 disp32 candidates, then confirm by decoding from the containing FDE.
starts = sorted(t.fdes)
calls = {}
code = {}
text = t.secs[".text"]
buf = read(".text",text["address"],text["size"])
pos = buf.find(b"\xff\x15")
while pos>=0:
    ip = text["address"]+pos
    g = ip+6+struct.unpack_from("<i",buf,pos+2)[0]
    pos = buf.find(b"\xff\x15",pos+1)
    if g not in (0x64e0700,0x64e0738):
        continue
    f = starts[bisect_right(starts,ip)-1]
    if f not in code:
        ins = list(md.disasm(t.body(f,t.fdes[f]["end"]-f),f))
        assert ins[-1].address+ins[-1].size==t.fdes[f]["end"]
        code[f] = ins
    j, = [j for j,i in enumerate(code[f]) if i.address==ip]
    i = code[f][j]
    assert i.mnemonic=="call" and i.size==6 and i.operands[0].mem.base==X86_REG_RIP
    calls[ip] = f,j,g

bound = {}
for o in objects:
    for names,s,off,n in o.functions():
        links = [(k,x) for k,x in o.relocations(s).items() if
                 "store..Ptr$u20$as$u20$core..ops..deref.." in o.symbol(x[1])]
        if not links:
            continue
        assert off==0 and n==len(o.section(s))
        hits = matched(o,s)
        print("candidate",names[0],n,len(links),len(hits))
        for f in hits:
            compare(o,s,f)
            for k,x in links:
                ip = f+k-2
                assert x[::2]==(9,-4) and calls[ip][0]==f
                assert calls[ip][2]==(0x64e0738 if "DerefMut" in o.symbol(x[1]) else 0x64e0700)
                assert ip not in bound
                bound[ip] = o,s
for ip,(f,j,g) in sorted(calls.items()):
    print("call",hex(ip),hex(f),hex(g),int(ip in bound),code[f][j].bytes.hex())
assert len(calls)==35 and len(bound)==24
print("calls",sorted(Counter((hex(g),ip in bound) for ip,(_,_,g) in calls.items()).items()))

def word(a):
    if a in t.slots:
        return slot(a)
    return struct.unpack("<Q",read(".data.rel.ro",a,8))[0]


def template(a):
    b = read(".rodata",a,256)
    at = count = 0
    while b[at]:
        tag = b[at]
        at += 1
        if tag==0xc0:
            count+=1
        else:
            assert tag<128
            b[at:at+tag].decode()
            at+=tag
    return b[:at+1],count


previous = Path("research/work-items/RE-002-i3929-elf-tracing-events/offline.log").read_text(encoding="utf-8")
resolved = set()
literals = {}
tables = set()
aligned = set()
for ip,(f,j,g) in sorted(calls.items()):
    if g!=0x64e0700 or ip==0x1784864:
        continue
    path,pre,c,m,vt,a,field,fmt,stack,second = trace(code[f],j,word)
    assert f"open {f:#x} {c:#x} path" in previous and (f,c) not in resolved
    assert word(word(m+48)+8)==7 and read(".rodata",slot(slot(m+48)),7)==b"message"
    blob,count = template(a)
    literals[a] = blob
    assert (count==2)==(c in (0x64f0a60,0x64f0a78)) and count in (1,2)
    if count==2:
        assert second==0x177ecc0
    if field==0x114:
        assert fmt in stream
    else:
        assert fmt not in stream
        name, = [n for n in symbols if n.endswith("4core3fmtbNtB5_5Debug3fmt")]
        compare(*method(*symbols[name][0]),fmt)
    resolved.add((f,c))
    print("event",*(hex(v) for v in (f,ip,c,m,vt,a,field,fmt,path[0].address,path[-1].address,*stack)))
    print("path",",".join(f"{p-f:x}" for p in pre) or "-",b"".join(i.bytes for i in path).hex())
    try:
        trace(code[f],j,word,8)
    except AssertionError:
        pass
    else:
        raise AssertionError("shifted stream accepted")
    if ip not in bound:
        assert a in (0x445814,0x43053a)
        continue
    o,s = bound[ip]
    rels = o.relocations(s)
    dests = {disp(f,k):k for k,x in rels.items() if path[0].address<=f+k<path[-1].address+5}
    assert {a,vt,fmt,g,0x5d004c0} <= dests.keys()
    print("fields",hex(f),*(f"{k:x}:{disp(f,k):x}" for k in rels
        if path[0].address<=f+k<path[-1].address+5))
    assert rels[dests[0x5d004c0]][0]==4
    assert "get_default" in o.symbol(rels[dests[0x5d004c0]][1])
    assert all(rels[dests[d]][0]==2 for d in (a,vt,fmt))
    if c in dests:
        assert "__CALLSITE" in o.symbol(rels[dests[c]][1])
        co,cs1,start,_ = ref(o,rels[dests[c]])
        assert start==0 and co.section(cs1)==read(".data",c,24)
        assert set(co.relocations(cs1))=={0}=={k for k in range(24) if c+k in t.slots}
        x = co.relocations(cs1)[0]
        assert x[0]==1
        mo,ms,start,_ = ref(co,x)
        assert start==0 and mo.section(ms)==read(".data.rel.ro",m,120)
        assert all(x[0]==1 for x in mo.relocations(ms).values())
        assert {k for k in range(120) if m+k in t.slots}==set(mo.relocations(ms))
        back = mo.relocations(ms)[64]
        assert back[0]==1 and ref(mo,back)[:3]==(co,cs1,0)
        print("cycle",hex(c),cs1,hex(m),ms,sorted(mo.relocations(ms)))
    else:
        assert c==0x64f1588 and slot(0x64e07c8)==c and 0x64e07c8 in dests
        assert "Debug3fmt" in o.symbol(rels[dests[fmt]][1])
    compare(*method(*ref(o,rels[dests[fmt]])),fmt)
    literal(o,rels[dests[a]],a,len(blob))
    v,r = table(o,rels[dests[vt]],vt,32,[24])
    assert "Arguments" in v.symbol(r[24][1]) and "Value" in v.symbol(r[24][1])
    if field==0x114:
        assert "StreamId" in o.symbol(rels[dests[fmt]][1])
    if count==2:
        assert second in dests
        compare(*method(*ref(o,rels[dests[second]])),second)
    aligned.add((f,c))
    tables.add(vt)

assert (len(resolved),len(aligned))==(19,12)
print("events",len(resolved),"sites",len({c for _,c in resolved}),"FDEs",len({f for f,_ in resolved}),
      "aligned",len(aligned),"tables aligned",len(tables))
print("bodies",len(bodies),"hashes",len({b for b,_,_ in bodies.values()}),
      "length",sum(len(b) for b,_,_ in bodies.values()),
      "raw",sum(r for _,r,_ in bodies.values()),"outside",sum(n for _,_,n in bodies.values()))

# Two other messages occur in callers without a full body match.
for va in (0x445814,0x43053a):
    data = literals[va]
    found = []
    for o in objects:
        if data not in o.data:
            continue
        for names,s,off,n in o.functions():
            for k,x in o.relocations(s).items():
                if x[0]!=2 or not o.syms[x[1]][2]:
                    continue
                d,i,h,l = ref(o,x)
                if d.section(i)[h:h+len(data)]==data:
                    b = o.section(s)
                    assert b[k-2]==0x8d and b[k-1]&0xc7==5 and l==len(data)
                    literal(o,x,va,l)
                    found.append((o.name,s,n,k,i,h,names[0]))
    assert len(found)==1
    print("unaligned",hex(va),*found[0])
print("distinct literal bytes",len({a+i for a,b in literals.items() for i in range(len(b))}))
assert len(literals)==12 and len(bodies)==48
assert len({a+i for a,b in literals.items() for i in range(len(b))})==806
print("controls passed: shifted result x19, changed literal, first code byte, truncated code, swapped Locations, Discount")
