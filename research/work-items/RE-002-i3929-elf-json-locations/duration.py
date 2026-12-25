"""Inspect the EvmRpcConfig Duration reader with a one-unit build of the same probe."""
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
q = u.Image((Path(sys.argv[1])/"duration").read_bytes())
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
s, = (a for a,name in q.names.items() if "8Duration" in name and "11deserialize" in name and "7StrRead" in name)
f = 0x17059e0
x, y = body(q, s), body(t, f)
assert len(x) == len(y) == 472 and u.cause(q.frame(s), t.frame(f)) == "equal"
print("F", hex(s), hex(f), hex(f+len(y)), hex(t.fdes[f]["fde"]), q.names[s])
fields = {k:text[s+k] for k in range(len(x)) if s+k in text}
masks = [(k, 4) for k in fields]
assert [a for a,d in t.fdes.items() if d["end"]-a == len(x) and u.same_code(x, masks, body(t,a))] == [f]
assert list(fields) == [107,140,197,255,263,398,408,420,439,450,462,468]
targets = [0x16ffc80,0x1700040,0x1700040,0x451210,0x450170,0x452a10,0x17421f0,
           0x640be20,0x17006b0,0x173ed60,0x640c070,0x64df520]
rows = []
for (k,(kind,i,add)), b in zip(fields.items(),targets,strict=True):
    a = field(q,s+k)
    assert field(t,f+k) == b
    if kind in (2,4):
        assert sym[i][2]+add+4 == a
    else:
        assert kind == 9 and relative(q,a) == sym[i][2] and relative(t,b) == 0x1681da0
        assert "panic_const_add_overflow" in sym[i][0]
    rows.append(dict(offset=k, width=4, kind=kind, addend=add, symbol=sym[i][0],
                     symbol_index=i, symbol_value=sym[i][2], probe_dest=a, target_dest=b))
    print("field", k, kind, i, add, hex(a), hex(b))
    if kind == 4:
        code = body(q,a)
        rel = [(j,4) for j in range(len(code)) if a+j in text]
        eq = u.same_code(code,rel,body(t,b))
        assert eq == (k in (140,197,439))
        print("helper",q.names[a],len(code),len(body(t,b)),eq,u.cause(q.frame(a),t.frame(b)),rel)
    if k in (255,263,398):
        literal = raw(q,".rodata",a,16)
        assert literal == raw(t,".rodata",b,16)
        if k == 398:
            assert literal == b"invalid Duration"
        print("literal",literal.hex())
    if k in (420,462):
        n = 32 if k == 420 else 24
        data = raw(q,".data.rel.ro",a,n)
        assert data == raw(t,".data.rel.ro",b,n)
        off = 24 if k == 420 else 0
        for e,v in ((q,a),(t,b)):
            assert [j for j in range(-7,n) if v+j in dyn[e]] == [off]
        kind2,i2,z = static[a+off]
        start,end = relative(q,a+off),relative(t,b+off)
        assert kind2 == 1 and sym[i2][2]+z == start
        print("RELATIVE",hex(a+off),hex(b+off),hex(start),hex(end),data.hex())
        if k == 420:
            assert data == struct.pack("<4Q",0,0,1,0) and end == 0x16f1030
            assert len(body(q,start)) == len(body(t,end)) == 25
            assert text[start+14][0] == 2
            assert u.same_code(body(q,start),[(14,4)],body(t,end))
            for e,m in ((q,start),(t,end)):
                assert raw(e,".rodata",field(e,m+14),3) == b"f64"
        else:
            assert data == struct.pack("<QQII",0,60,570,9)
            assert raw(q,".rodata",start,60) == raw(t,".rodata",end,60) == b"/home/ubuntu/hl/code_Mainnet/z_vendor/serde_json/src/read.rs"


def place(source, destinations):
    result = bytearray(source)
    for k,d in zip(fields,destinations,strict=True):
        struct.pack_into("<i",result,k,d-(f+k+4))
    return result


report = bp.compare(x,y,rows)
assert report["relocation_qualified"] and report["raw_equal_bytes"] == 426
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
caller = 0x17080e0
assert calls == [(caller,ip) for ip in (0x1708657,0x17086a1,0x170876e,0x1708871)]
assert t.fdes[caller]["end"] == 0x1708b42
assert field(t,0x17089c3+3) == 0x640c1a0 and relative(t,0x640c1b8) == 0x17577c0
assert raw(t,".rodata",field(t,0x17577c0+14),19) == b"struct EvmRpcConfig"
for ip,key in ((0x17089f5,b"get_logs_time_limit"),(0x1708a0c,b"max_concurrent_get_logs_calls"),
               (0x1708a23,b"expensive_call_time_limit"),(0x1708a3a,b"max_concurrent_expensive_calls")):
    assert raw(t,".rodata",field(t,ip+3),len(key)) == key
print("EvmRpcConfig",hex(caller),[hex(ip) for g,ip in calls])
doc = dict(target_sha256=u.SHA256, start=f, end=f+len(y), source=s, symbol=q.names[s],
           target_body_sha256=sha(y), source_body_sha256=sha(x), calls=calls,
           relocations=rows, comparison=report)
blob = str(here/"duration.bin")
record = str(here/"duration.json")
pins = {}
write = "--register" in sys.argv
for path,data in ((blob,x),(record,(json.dumps(doc,indent=2)+"\n").encode())):
    if write:
        Path(path).write_bytes(data)
    assert Path(path).read_bytes() == data
    pins[path] = sha(data)
    print(path,pins[path])
w = dict(id="node115-evm-rpc-json-duration-17059e0",target="node115",component="evm-rpc",
         label="EvmRpcConfig Duration reader, finite nonnegative f64 via serde_json StrRead",
         start=f,end=f+len(y),target_body_sha256=sha(y),evidence=record,
         source_kind="Rust 1.95.0 ThinLTO, serde_json 1.0.152, one final codegen unit",
         source=dict(path=blob,encoding="binary",offset=0,length=len(x),body_sha256=sha(x)),
         boundary_basis="Complete FDE and unique matching Duration deserializer, four EvmRpcConfig calls",
         relocations=dict(path=record,pointer=["relocations"]))
reg = load()
hits = [v for v in reg["windows"] if v["target"]=="node115" and v["start"]<f+len(y) and v["end"]>f]
assert hits == [w] or (write and not hits),hits
if write:
    upsert_windows([w],shard="research/byte-windows/fp-evm-rpc.json",evidence=pins)
else:
    assert pins.items() <= reg["evidence_sha256"].items()
