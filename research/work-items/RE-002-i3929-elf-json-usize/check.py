"""RE-002 #3929. Disambiguate usize and u64 via the two Expected tables."""
from pathlib import Path
from hashlib import sha256
import bisect
import json
import struct
import sys

import capstone
import numpy as np

sys.path.insert(0, "tools")
import byte_progress as bp
import unwind_compare_115 as u
from vaults_registry_i3925 import load, upsert_windows

if not __debug__:
    raise RuntimeError("assertions required")
assert sys.argv[2:] in ([], ["--register"])
assert u.SHA256 == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
here = Path(__file__).resolve().parent.relative_to(Path.cwd())
t = u.load_target()
q = u.Image((Path(sys.argv[1])/"out/release/evm_rpc_json").read_bytes())
cs = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
sym = list(q._symtab(".symtab", ".strtab"))


def sha(data):
    return sha256(data).hexdigest()


def raw(e, section, a, n):
    i = e._offset(section, a)
    assert e._offset(section, a+n-1) == i+n-1
    return e.data[i:i+n]


def relas(e, section):
    r = {}
    for a, typ, add in struct.iter_unpack("<QQq", raw(e, section, e.secs[section]["address"], e.secs[section]["size"])):
        assert a not in r
        r[a] = typ & 0xffffffff, typ >> 32, add
    return r


def field(e, a):
    return a+4+struct.unpack("<i", raw(e, ".text", a, 4))[0]


def body(e, a):
    return e.body(a, e.fdes[a]["end"]-a)


def relative(e, a):
    kind, idx, dest = dyn[e][a]
    assert (kind, idx) == (8, 0)
    return dest


print("node115", u.SHA256, "probe", sha(q.data))
text = relas(q, ".rela.text")
static = relas(q, ".rela.data.rel.ro")
dyn = {e: relas(e, ".rela.dyn") for e in (q, t)}
s, = (a for a,name in q.names.items() if "10from_trait" in name and "7StrReadjE" in name)
f = 0x1574a60
x, y = body(q, s), body(t, f)
assert len(x) == len(y) == 772 and u.cause(q.frame(s), t.frame(f)) == "equal"
print("F", hex(s), hex(f), hex(f+len(y)), hex(t.fdes[f]["fde"]), q.names[s])
fields = {k:text[s+k] for k in range(len(x)) if s+k in text}
masks = [(k, 4) for k in fields]
assert [a for a,d in t.fdes.items() if d["end"]-a == len(x) and u.same_code(x, masks, body(t,a))] == [f]
alt, = (a for a,name in q.names.items() if "10from_trait" in name and "7StrReadyE" in name)
assert u.same_code(body(q,alt),masks,y)
assert {j:text[alt+j][0] for j in range(len(x)) if alt+j in text} == {j:r[0] for j,r in fields.items()}
print("u64 control",hex(alt),q.names[alt],sha(body(q,alt)))
assert list(fields) == [165,197,262,322,338,382,435,451,470,486,631,643,658,674,696,712,724,730,760,768]
targets = [0x1575390,0x64df4a0,0x1575d40,0x63fedf0,0x64e0910,0x1575d40,
           0x63fc8a8,0x64e0900,0x63fc8a8,0x64e0900,0x1575390,0x63fedf0,
           0x15763b0,0x159ce10,0x63fedf0,0x64e0910,0x63ff260,0x64df520,
           0x64df4a0,0x63f0a50]


def plt(e,a):
    assert raw(e,".plt",a,2) == bytes.fromhex("ff25")
    ptr = a+6+struct.unpack("<i",raw(e,".plt",a+2,4))[0]
    typ,i,add = relas(e,".rela.plt")[ptr]
    assert typ == 7 and add == 0
    return list(e._symtab(".dynsym",".dynstr"))[i][0]


def expected(e,a):
    assert raw(e,".data.rel.ro",a,32) == struct.pack("<4Q",0,0,1,0)
    assert [j for j in range(-7,32) if a+j in dyn[e]] == [24]
    m = relative(e,a+24)
    code = body(e,m)
    assert len(code)==25 and code[18]==0xba
    size, = struct.unpack_from("<I",code,19)
    return m,raw(e,".rodata",field(e,m+14),size)


rows = []
for (k,(kind,i,add)),b in zip(fields.items(),targets,strict=True):
    a = field(q,s+k)
    assert field(t,f+k) == b
    row = dict(offset=k,width=4,kind=kind,addend=add,symbol_index=i,symbol=sym[i][0],
               symbol_value=sym[i][2],probe_dest=a,target_dest=b)
    rows.append(row)
    print("field",k,kind,i,add,hex(a),hex(b))
    if k == 768:
        assert kind == 4 and add == -4
        assert sym[i][0] == plt(t,b) == plt(q,a) == "_Unwind_Resume"
        continue
    if kind in (2,4):
        assert sym[i][2]+add+4 == a
    else:
        assert kind == 9 and add == -4
        assert raw(q,".got",a,8) == raw(t,".got",b,8) == bytes(8)
        a,b = relative(q,a),relative(t,b)
        assert a == sym[i][2]
        row.update(probe_got_addend=a,target_got_addend=b)
        print("GOT",hex(a),hex(b),sym[i][0])
    if kind == 2:
        off,n = (0,24) if k == 724 else (24,32)
        kind2,i2,z = static[a+off]
        assert kind2 == 1 and sym[i2][2]+z == relative(q,a+off)
        data = raw(q,".data.rel.ro",a,n)
        assert data == raw(t,".data.rel.ro",b,n)
        row.update(probe_addend=relative(q,a+off),target_addend=relative(t,b+off))
        print("RELATIVE",hex(a+off),hex(b+off),hex(relative(q,a+off)),hex(relative(t,b+off)),data.hex())
        if k == 724:
            assert data == struct.pack("<QQII",0,60,570,9)
            for e,v in ((q,a),(t,b)):
                assert [j for j in range(-7,24) if v+j in dyn[e]] == [0]
                assert raw(e,".rodata",relative(e,v),60) == b"/home/ubuntu/hl/code_Mainnet/z_vendor/serde_json/src/read.rs"
            continue
        m,word = expected(q,a)
        h,label = expected(t,b)
        _,wrong = expected(q,field(q,alt+k))
        assert h == 0x1529cc0 and label == word == b"usize" and wrong == b"u64"
        print("Expected",word,wrong)
        a,b = m,h
    code = body(q,a)
    rel = [(j,4) for j in range(len(code)) if a+j in text]
    eq = u.same_code(code,rel,body(t,b))
    why = u.cause(q.frame(a),t.frame(b))
    assert eq == (b not in (0x1575390,0x635de30)) and (not eq or why=="equal")
    print("helper",q.names[a],len(code),len(body(t,b)),eq,why,rel)


def place(source, destinations):
    result = bytearray(source)
    for k,d in zip(fields,destinations,strict=True):
        struct.pack_into("<i",result,k,d-(f+k+4))
    return result


report = bp.compare(x,y,rows)
assert report["relocation_qualified"] and report["equal_non_relocation_bytes"] == 692
assert place(x,targets) == y and not u.same_code(x,masks,y[:-1])
for k in range(len(y)):
    assert place(x,targets) != y[:k]+bytes([y[k]^1])+y[k+1:]
for j in range(len(rows)):
    bad = targets.copy()
    bad[j] += 1
    assert place(x,bad) != y
print("compare",report,"placed",len(y),"controls",len(y),len(rows),1)

# Find all direct rel32 calls by decoding candidates from FDE starts.
starts = sorted(t.fdes)
sec = t.secs[".text"]
calls = []
for off in range(0,sec["size"]-3,1<<20):
    n = min(1<<20,sec["size"]-3-off)
    va = sec["address"]+off
    d = np.ndarray((n,),"<i4",t.data,sec["offset"]+off,(1,))
    for j in np.flatnonzero(d+np.arange(va+4,va+4+n)==f):
        p = va+int(j)-1
        g = starts[bisect.bisect_right(starts,p)-1]
        for ip,size,op,args in cs.disasm_lite(body(t,g),g):
            if ip == p and op == "call" and size == 5 and args == hex(f):
                calls.append((g,ip))
assert calls == [(0x1501b80,0x1501d8a)]
print("caller",hex(calls[0][0]),hex(calls[0][1]),hex(t.fdes[calls[0][0]]["end"]))
doc = dict(target_sha256=u.SHA256, start=f, end=f+len(y), source=s, symbol=q.names[s],
           target_body_sha256=sha(y), source_body_sha256=sha(x), calls=calls,
           relocations=rows, comparison=report)
blob = str(here/"reader.bin")
record = str(here/"reader.json")
pins = {}
write = "--register" in sys.argv
for path,data in ((blob,x),(record,(json.dumps(doc,indent=2)+"\n").encode())):
    if write:
        Path(path).write_bytes(data)
    assert Path(path).read_bytes() == data
    pins[path] = sha(data)
    print(path,pins[path])
w = dict(id="node115-serde-json-str-usize-1574a60",target="node115",component="foundation",dependency="vendored-crates",
         label="serde_json 1.0.152 from_trait::<StrRead, usize> (two Expected tables)",
         start=f,end=f+len(y),target_body_sha256=sha(y),evidence=record,
         source_kind="Rust 1.95.0 ThinLTO, serde_json 1.0.152, tikv-jemallocator 0.6.0",
         source=dict(path=blob,encoding="binary",offset=0,length=len(x),body_sha256=sha(x)),
         boundary_basis="Complete FDE, unique matching StrRead reader and usize Expected methods",
         relocations=dict(path=record,pointer=["relocations"]))
reg = load()
hits = [v for v in reg["windows"] if v["target"]=="node115" and v["start"]<f+len(y) and v["end"]>f]
assert hits == [w] or (write and not hits),hits
if write:
    upsert_windows([w],shard="research/byte-windows/dep-vendored-crates-05.json",evidence=pins)
else:
    assert pins.items() <= reg["evidence_sha256"].items()
