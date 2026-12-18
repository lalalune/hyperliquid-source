"""Bind the seven HTTP/0.2 header length arrays to their lookup and inline users."""
from bisect import bisect_right
from collections import defaultdict
from hashlib import sha256
from pathlib import Path
import re
import struct
import sys

import capstone

sys.path.insert(0, "tools")
import unwind_compare_115 as u

if not __debug__:
    raise RuntimeError("assertions required")
assert u.SHA256 == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
t = u.load_target()
print("node #115", u.SHA256)
md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
starts = sorted(t.fdes)
bodies = {}
literals = set()
tables = set()


def read(name, a, n):
    pos = t._offset(name, a)
    assert t._offset(name, a+n-1) == pos+n-1
    return t.data[pos:pos+n]


def disp(ip):
    return ip+4+struct.unpack("<i", t.body(ip, 4))[0]


def slot(a):
    return int(t.slots[a], 16)


def load(root):
    symbols = defaultdict(list)
    functions = []
    for p in sorted((Path(root)/"release/deps").glob("hl_*probe-*.rcgu.o")):
        data = p.read_bytes()
        if data[:4] != b"\x7fELF":
            continue
        o = u.Object(data)
        o.name = p.name
        o.symbols = symbols
        for pos, kind, s, h, n in o.syms:
            if s and n and o.text(pos):
                symbols[o.text(pos)].append((o, s, h, n))
        for names, s, h, n in o.functions():
            if not h and n == len(o.section(s)):
                functions.append((o, s, names[0]))
    return functions


def find(functions, token, unit=""):
    (o, s), = [(o, s) for o, s, name in functions if token in name and unit in o.name]
    return o, s


def ref(o, x, adjust=0):
    kind, i, add = x
    _, _, s, h, n = o.syms[i]
    if not s:
        (o, s, h, n), = o.symbols[o.symbol(i)]
    return o, s, h+add+adjust


def pc(o, s, k):
    x = o.relocations(s)[k]
    assert x[0] == 2
    obj, sec, h = ref(o, x, 4)
    assert h == 0
    return obj, sec


def compare(o, s, f):
    b = o.section(s)
    n = len(b)
    assert t.fdes[f]["end"] == f+n
    fields = o.relocations(s)
    mask = {j for k in fields for j in range(k,k+4)}
    assert len(mask) == 4*len(fields) and 0 not in mask
    assert all(x[0] in (2,4,9) and 0 <= k <= n-4 for k,x in fields.items()), (hex(f),fields)
    raw = t.body(f,n)
    diff = {j for j in range(n) if b[j]!=raw[j]}
    assert diff <= mask
    frame = t.frame(f)
    cf = o.frame(s,0)
    changes = u.differences(cf,frame)
    if changes:
        assert changes == ["cfa"] and cf["cfa"].rstrip(b"\0") == frame["cfa"].rstrip(b"\0")
        print("cfa",hex(f),cf["cfa"].hex(),frame["cfa"].hex())
    assert not u.same_code(b,[(k,4) for k in fields],bytes([raw[0]^1])+raw[1:])
    if f in bodies:
        assert bodies[f][0] == b
        return
    bodies[f] = b,n-len(diff),n-len(mask)
    print("body",hex(f),hex(frame["fde"]),n,n-len(diff),n-len(mask),sha256(b).hexdigest(),
          sha256(raw).hexdigest(),o.name,s,",".join(f"{k}/{x[0]}/{x[2]}" for k,x in sorted(fields.items())))


fork, vendor = map(load,sys.argv[1:])
leaf = "StandardHeader6as_str"
examples = {
    0x177e6a0: (fork, ".h2-", 0x482c10, 0x482e98),
    0x2e542f0: (fork, ".http-", 0x619c28, 0x619eb0),
    0x2e5a4d0: (vendor, ".http-", 0x61bf50, 0x61c1d8),
    0x2e69e40: (vendor, "cgu.13.", 0x61d710, 0x61d998),
    0x2e768f0: (fork, ".hyper.hyper.e996a6e51163b8c-cgu.00.", 0x620800, 0x6459df8),
    0x2e97c40: (fork, ".hyper.hyper.e996a6e51163b8c-cgu.07.", 0x623998, 0x623c20),
}
expected = {}
all_names = []
leaves = {}
for f,(build,unit,a,b) in examples.items():
    o,s = find(build,leaf,unit)
    leaves[f] = o,s
    compare(o,s,f)
    absolute = b==0x6459df8
    k1,k2 = (10,21) if absolute else (3,18)
    assert sorted(o.relocations(s)) == [k1,k2] and (disp(f+k1),disp(f+k2))==(a,b)
    obj,ls = pc(o,s,k1)
    raw = obj.section(ls)
    assert len(raw)==648 and not obj.relocations(ls) and raw==read(".rodata",a,648)
    assert raw!=read(".rodata",a+8,648)
    expected[f+k1-3] = a
    obj,rs = pc(o,s,k2)
    stride = 8 if absolute else 4
    r = obj.relocations(rs)
    assert sorted(r)==list(range(0,81*stride,stride))
    assert obj.section(rs)==bytes(81*stride)
    pointers = read(".data.rel.ro" if absolute else ".rodata",b,81*stride)
    print("leaf",hex(f),t.body(f,30).hex(),hex(a),hex(b),ls,rs,sha256(pointers).hexdigest())
    names = []
    addresses = []
    for j,n in enumerate(struct.unpack("<81Q",raw)):
        k = stride*j
        assert r[k][0]==(1 if absolute else 2)
        # PC32 is S+A-P. The generated addend includes the entry offset.
        d,sec,h = ref(obj,r[k],0 if absolute else -k)
        data = d.section(sec)[h:h+n]
        assert h>=0 and len(data)==n and data.isascii() and data.islower()
        if absolute:
            assert pointers[k:k+8]==bytes(8)
            dest = slot(b+k)
        else:
            dest = b+struct.unpack_from("<i",pointers,k)[0]
        assert read(".rodata",dest,n)==data
        assert read(".rodata",dest,n)!=bytes([data[0]^1])+data[1:]
        names.append(data)
        addresses.append(dest)
        literals.update(range(dest,dest+n))
    assert len(set(names))==81 and names[0]==b"accept" and names[-1]==b"x-xss-protection"
    if all_names:
        assert names==all_names
    else:
        all_names=names
        print("lengths",raw.hex())
        print("names",*(v.decode() for v in names))
    assert names!=names[1:]+names[:1]
    tables.update(range(a,a+648))
    tables.update(range(b,b+81*stride))
    print("destinations",*(hex(x) for x in addresses))

for f,token,fields in [(0x17a83d0,"calculate_headermap_size",{39:0x49b438}),
                       (0x2e77070,"write_headers_original_case",{1089:0x6459df8,1099:0x620800,
                                                                 1500:0x620800,1511:0x6459df8})]:
    o,s = find(fork,token)
    compare(o,s,f)
    for k,a in fields.items():
        assert disp(f+k)==a
        obj,sec = pc(o,s,k)
        if a==0x49b438:
            assert obj.section(sec)==raw==read(".rodata",a,648)
            tables.update(range(a,a+648))
            print("inline-size",t.body(0x17a8469,0x17a8480-0x17a8469).hex())
        else:
            assert (obj,sec)==pc(*leaves[0x2e768f0],21 if a==0x6459df8 else 10)
        if a!=0x6459df8:
            expected[f+k-3]=a
        print("inline",hex(f+k),hex(a),sec,t.body(f+k-3,7).hex())

lengths = set()
pos = -1
while (pos:=t.data.find(raw,pos+1))!=-1:
    assert t._offset(".rodata",pos)==pos
    lengths.add(pos)
assert lengths==set(expected.values()) and len(lengths)==7
text = t.secs[".text"]
code = t.data[text["offset"]:text["offset"]+text["size"]]
refs = {}
for match in re.finditer(rb"(?=[\x48-\x4f]\x8d[\x05\x0d\x15\x1d\x25\x2d\x35\x3d])",code):
    ip = text["address"]+match.start()
    a = disp(ip+3)
    if a in lengths:
        refs[ip]=a
assert refs==expected
print("distinct tables",len(tables),"distinct names bytes",len(literals))
assert not tables.intersection(literals)

# Scan candidate calls and confirm actual instruction boundaries within FDEs.
for f in leaves:
    hits = []
    for m in re.finditer(b"\xe8", code):
        ip = text["address"]+m.start()
        if ip+5+struct.unpack_from("<i",code,m.start()+1)[0]!=f:
            continue
        caller = starts[bisect_right(starts,ip)-1]
        n = t.fdes[caller]["end"]-caller
        if caller<=ip<caller+n and any(a==ip and op=="call" and arg==hex(f)
                                       for a,_,op,arg in md.disasm_lite(t.body(caller,n),caller)):
            hits.append((caller,ip))
    print("calls",hex(f),*(f"{a:x}/{b:x}" for a,b in hits))
    assert hits and len(hits)==dict(zip(examples,(2,6,3,1,2,1)))[f]

assert [all_names[i] for i in (20,67,68,69,71)] == [
    b"connection",b"te",b"trailer",b"transfer-encoding",b"upgrade"]
for a,j in [(0x457ec0,68),(0x4577e0,69),(0x457920,71),(0x457ba0,67),(0x458520,20)]:
    assert read(".rodata",a,32)==struct.pack("<4Q",0,j,0,0)
    print("key",hex(a),j,all_names[j].decode())

# Distinguish the callers using Location and callsite source coordinates.
roots = [0x2e97c60,0x2e6a390]
locations = []
messages = set()
peers = {}
for f,build,lookup,path in [
    (roots[0],fork,0x2e97c40,b"z_forks/hyper-fork/src/proto/h2/mod.rs"),
    (roots[1],vendor,0x2e69e40,b"/home/ubuntu/hl/code_Mainnet/z_vendor/hyper/src/proto/h2/mod.rs")]:
    o,s = find(build,"strip_connection_headers")
    compare(o,s,f)
    assert (o,s)!=leaves[lookup] and o==leaves[lookup][0]
    assert o.relocations(s)[531][0]==4 and disp(f+531)==lookup
    assert ref(o,o.relocations(s)[531],4)==(*leaves[lookup],0)
    seen = set()
    loc = {}
    pending = []
    for k,x in sorted(o.relocations(s).items()):
        a = disp(f+k)
        name = o.symbol(x[1])
        print("edge",hex(f),k,hex(a),name)
        if x[0]==9:
            assert x[2]==-4 and read(".got",a,8)==bytes(8)
            print("got",hex(a),hex(slot(a)))
            if a==0x64df748:
                assert "MAX_LEVEL" in name and slot(a)==0x64fee60
                continue
            a=slot(a)
        if a in seen:
            continue
        seen.add(a)
        if 0x1000000<=a<0x6400000:
            if name=="_Unwind_Resume":
                assert a==0x63f0a50
                continue
            pending.append((a,o,x,4))
            continue
        assert x[0]==2
        obj,sec,h=ref(o,x,4)
        if a<0x1000000:
            n = 16 if 0x455750<=a<=0x459000 else (40 if a==0x441494 else len(obj.section(sec))-h)
            data = obj.section(sec)[h:h+n]
            assert len(data)==n and h>=0 and read(".rodata",a,n)==data, (k,h,n,data[:32])
            print("constant",hex(a),n,data.hex())
            continue
        if a>=0x64f0000:
            assert h in (0,16) and "__CALLSITE" in name
            if h:
                continue
            assert obj.section(sec)==read(".data",a,24)
            meta=slot(a)
            d,r,z=ref(obj,obj.relocations(sec)[0])
            assert z==0 and d.section(r)==read(".data.rel.ro",meta,120)
            assert slot(meta+64)==a and ref(d,d.relocations(r)[64])==(obj,sec,0)
            line=struct.unpack_from("<I",d.section(r),12)[0]
            label=b"event "+path+b":"+str(line).encode()
            for j,data in [(16,label),(32,b"hyper::proto::h2"),(80,b"hyper::proto::h2"),(96,path)]:
                l,q,y=ref(d,d.relocations(r)[j])
                assert struct.unpack_from("<Q",d.section(r),j+8)[0]==len(data)
                assert l.section(q)[y:y+len(data)]==read(".rodata",slot(meta+j),len(data))==data
            print("site",hex(a),hex(meta),line,hex(slot(meta+16)),hex(slot(meta+96)))
            messages.add(a)
            continue
        assert h==0
        data=obj.section(sec)
        assert data==read(".data.rel.ro",a,len(data))
        rel=obj.relocations(sec)
        if len(data)==24:
            n,line,col=struct.unpack_from("<QII",data,8)
            assert sorted(rel)==[0] and n==len(path)
            d,r,y=ref(obj,rel[0])
            assert d.section(r)[y:y+n]==read(".rodata",slot(a),n)==path
            loc[k]=(line,col)
            print("location",hex(a),hex(slot(a)),line,col)
        else:
            assert len(data)==32 and sorted(rel)==[24]
            print("vtable",hex(a),data.hex(),hex(slot(a+24)))
            pending.append((slot(a+24),obj,rel[24],0))
    locations.append(loc)
    peers[f] = set()
    for a,obj,x,adjust in pending:
        d,r,h=ref(obj,x,adjust)
        assert h==0
        if a==0x5d004c0:
            assert d.relocations(r)[34][0]==19
            print("TLSGD",hex(a),d.section(r)[30:46].hex(),t.body(a+30,16).hex())
            continue
        if a==0x5cffdc0:
            assert "__is_enabled" in obj.symbol(x[1])
            print("extent-mismatch",hex(a),len(d.section(r)),t.fdes[a]["end"]-a)
            assert len(d.section(r))==409 and t.fdes[a]["end"]-a==413
            continue
        compare(d,r,a)
        peers[f].add(a)

assert len(messages)==8
assert locations[0] and {k:(line+1,col) for k,(line,col) in locations[0].items()}==locations[1]
print("location pairs",len(locations[0]))
assert slot(0x64e16d0)==roots[0]!=roots[1]
assert t.body(0x173bf8d,2)==b"\xff\x15" and disp(0x173bf8f)==0x64e16d0
print("client",hex(0x173bf8d),t.body(0x173bf8d,6).hex(),hex(0x64e16d0),hex(roots[0]))
print("peers",*(len(p) for p in peers.values()),"shared",len(set.intersection(*peers.values())))
print("totals",len(bodies),len({b for b,_,_ in bodies.values()}),
      sum(len(b) for b,_,_ in bodies.values()),sum(r for _,r,_ in bodies.values()),
      sum(m for _,_,m in bodies.values()),sum(len(b)==r for b,r,_ in bodies.values()))
assert len(bodies)==33 and len(tables)==6804 and len(literals)==6010
assert all(len(b)!=r for b,r,_ in bodies.values())
assert len(set.intersection(*peers.values()))==7
