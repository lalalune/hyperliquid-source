"""RE-001 #3929. Predict parse_opt without reading its instruction fields."""
import runpy
from pathlib import Path

if not __debug__:
    raise RuntimeError("assertions required")
packet = Path(__file__).resolve().parent
base = runpy.run_path(str(packet.parent/"argv-parser/check.py"))
globals().update({k:base[k] for k in
    "image sha lib prior dirs native windows rel md extents struct json".split()})
v = 0x163a070
frames = {r["start"]:r for r in prior["PREV"]["fde_extents"](image)[1]
          if r["section"] == ".text" and 0x162c800 <= r["start"] < 0x1676000}
w = windows[v]
name = w["label"].split()[-1]
arch = Path("research/work-items/RE-002-node115-rust-vendor-wave5-census/bodies.bin")
raw = arch.read_bytes()[40731:40731+1080]
if not (sha(raw) == "817f219cc781713a2216f388f7627e8639981a96ed825fa64d516b633992674c"):
    raise AssertionError()
print(sha(image), sha((packet.parent/"argv-parser/probe.rs").read_bytes()))
print("compiler", raw.hex())
relocations = lib["relocations"]


def body(a):
    if not (a != v):
        raise AssertionError()
    return native(a, frames[a]["end"]-a)


def trace(a, symbol, role):
    (obj, sym), = defs[symbol]
    fields = relocations(obj, sym)
    if not (a in pos[symbol] and len(pos[symbol]) == 2):
        raise AssertionError()
    dst = set()
    for p,k,add,n in fields:
        if role not in n:
            continue
        if not (k == 4 and add == -4):
            raise AssertionError()
        target = a+p-add+struct.unpack_from("<i", body(a),p)[0]
        if not (target in pos[n]):
            raise AssertionError()
        print(hex(a), symbol, p, body(a)[p-1:p+4].hex(), hex(target), n)
        dst.add((target,n))
    (pair,) = dst
    return pair


def unique(key):
    (q,) = refs[key]
    sites = refs[key][q]
    if not (sites and all(a != v for a,p in sites)):
        raise AssertionError()
    a,p = sites[0]
    print("witness", key, hex(q), len(sites), hex(a), p, wit[a]["sha256"])
    return q


def data_check(n, q):
    (obj,t), = data[n]
    src = obj.section(t)
    got = prior["read_va"](image,q,len(src))
    if len(src) == 248:
        if not (src == got):
            raise AssertionError()
        pointers = [(p,rel[q+p]) for p,k,add,s in obj.rels(t)]
        if not (all(k == 1 and add == 0 for p,k,add,s in obj.rels(t))):
            raise AssertionError()
        print("vtable",hex(q),sha(src),[(p,hex(a)) for p,a in pointers])
    else:
        if not (len(src) == 24 and src[16:] == got[16:]):
            raise AssertionError()
        (p,k,add,ref), = obj.rels(t)
        if not ((p,k) == (0,1)):
            raise AssertionError()
        start = ref[3]+add
        left = obj.section(ref[2])[start:start+int.from_bytes(src[8:16],"little")]
        right = prior["read_va"](image,rel[q],int.from_bytes(got[8:16],"little"))
        if not (left.endswith(b"/src/osstringext.rs") and right.endswith(b"/clap/src/osstringext.rs")):
            raise AssertionError()
        if not (left != right):
            raise AssertionError()
        print("Location",hex(q),src.hex(),got.hex(),sha(left),sha(right),hex(rel[q]))


outputs = []
for directory in dirs:
    defs,data = lib["objects_by_name"](prior,directory/"deps")
    (obj,sym), = defs[name]
    if not (obj.symbol_bytes(sym) == raw):
        raise AssertionError()
    fields = relocations(obj,sym)
    if not (len(fields) == 21):
        raise AssertionError()
    pos,hits,refs,wit = lib["local_index"](frames,defs,{v:raw},body)
    if not (v not in wit and pos[name] == {v}):
        raise AssertionError()
    slot = unique((9,name))
    if not (rel[slot] == v):
        raise AssertionError()
    leaf = {}
    for label in sorted(defs):
        if "14add_val_to_arg17h" not in label:
            continue
        outer = unique((4,label))
        a,n = trace(outer,label,"21add_single_val_to_arg")
        dest,last = trace(a,n,"15needs_more_vals")
        leaf[last] = dest
    if not (set(leaf.values()) == {0x16671a0,0x1667370}):
        raise AssertionError()
    bindings = []
    for p,k,add,n in fields:
        q = leaf[n] if n in leaf else unique((k,n))
        if k == 2:
            data_check(n,q)
        if k == 9 and n in defs:
            if not (rel[q] in pos[n]):
                raise AssertionError()
        bindings.append(q)
    placed = lib["apply"](v,raw,fields,bindings)
    outputs.append((fields,bindings,placed))
if not (outputs[0] == outputs[1]):
    raise AssertionError()
if not (frames[v]["end"] == v+len(placed)):
    raise AssertionError()
extents({a:frames[a]["end"] for a in [v,0x1630c90,0x16300c0,0x162fc50,0x162f9c0,
                                      0x1636270,0x1636080,0x16671a0,0x1667370]})
target = native(v,len(raw))
if not (placed == target):
    raise AssertionError()
for j,((p,k,add,n),q) in enumerate(zip(fields,bindings,strict=True)):
    bad = bindings.copy()
    bad[j] = next(x for x in leaf.values() if x != q) if n in leaf else q+8
    wrong = lib["apply"](v,raw,fields,bad)
    if not (wrong != target):
        raise AssertionError()
    print("field",p,k,add,n,hex(q),placed[p:p+4].hex(),"rejected",hex(bad[j]))
if not (native(v+1,len(raw)) != placed and placed[:-1] != target):
    raise AssertionError()
parser_sites = {i.address for i in md.disasm(body(0x1630c90),0x1630c90) if i.mnemonic == "call"}
if not ({0x163180c,0x1631c90} <= parser_sites):
    raise AssertionError()
for pc,callee in [(0x163180c,0x16300c0),(0x1631c90,v)]:
    ins, = md.disasm(native(pc,6),pc)
    addr = pc+6+struct.unpack_from("<i",ins.bytes,2)[0]
    if not (ins.bytes[:2] == b"\xff\x15" and rel[addr] == callee):
        raise AssertionError()
    print("incoming",hex(pc),ins.bytes.hex(),hex(addr),hex(callee))
print("placed",placed.hex())
print(json.dumps(dict(id=w["id"], label=name, dependency="clap 2.34.0", va=hex(v),
    size=len(raw), file_offset=hex(v-4096), source_sha256=sha(raw), target_sha256=sha(image),
    raw_equal=sum(x==y for x,y in zip(raw,target)), placed_equal=len(target),
    placed_sha256=sha(placed), masks=[], relocation_offsets=[p for p,*_ in fields]),sort_keys=True))
