"""RE-001 #3929. Predict parse_opt without reading its instruction fields."""
import runpy
from pathlib import Path


def _strict_all(iterable):
    """strict-all: like all(), but an empty iterable is False, not vacuously True."""
    items = list(iterable)
    return bool(items) and all(items)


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
assert sha(raw) == "817f219cc781713a2216f388f7627e8639981a96ed825fa64d516b633992674c"
print(sha(image), sha((packet.parent/"argv-parser/probe.rs").read_bytes()))
print("compiler", raw.hex())
relocations = lib["relocations"]


def body(a):
    assert a != v
    return native(a, frames[a]["end"]-a)


def trace(a, symbol, role):
    (obj, sym), = defs[symbol]
    fields = relocations(obj, sym)
    assert a in pos[symbol] and len(pos[symbol]) == 2
    dst = set()
    for p,k,add,n in fields:
        if role not in n:
            continue
        assert k == 4 and add == -4
        target = a+p-add+struct.unpack_from("<i", body(a),p)[0]
        assert target in pos[n]
        print(hex(a), symbol, p, body(a)[p-1:p+4].hex(), hex(target), n)
        dst.add((target,n))
    (pair,) = dst
    return pair


def unique(key):
    (q,) = refs[key]
    sites = refs[key][q]
    assert sites and all(a != v for a,p in sites)
    a,p = sites[0]
    print("witness", key, hex(q), len(sites), hex(a), p, wit[a]["sha256"])
    return q


def data_check(n, q):
    (obj,t), = data[n]
    src = obj.section(t)
    got = prior["read_va"](image,q,len(src))
    if len(src) == 248:
        assert src == got
        pointers = [(p,rel[q+p]) for p,k,add,s in obj.rels(t)]
        assert _strict_all(k == 1 and add == 0 for p,k,add,s in obj.rels(t))
        print("vtable",hex(q),sha(src),[(p,hex(a)) for p,a in pointers])
    else:
        assert len(src) == 24 and src[16:] == got[16:]
        (p,k,add,ref), = obj.rels(t)
        assert (p,k) == (0,1)
        start = ref[3]+add
        left = obj.section(ref[2])[start:start+int.from_bytes(src[8:16],"little")]
        right = prior["read_va"](image,rel[q],int.from_bytes(got[8:16],"little"))
        assert left.endswith(b"/src/osstringext.rs") and right.endswith(b"/clap/src/osstringext.rs")
        assert left != right
        print("Location",hex(q),src.hex(),got.hex(),sha(left),sha(right),hex(rel[q]))


outputs = []
for directory in dirs:
    defs,data = lib["objects_by_name"](prior,directory/"deps")
    (obj,sym), = defs[name]
    assert obj.symbol_bytes(sym) == raw
    fields = relocations(obj,sym)
    assert len(fields) == 21
    pos,hits,refs,wit = lib["local_index"](frames,defs,{v:raw},body)
    assert v not in wit and pos[name] == {v}
    slot = unique((9,name))
    assert rel[slot] == v
    leaf = {}
    for label in sorted(defs):
        if "14add_val_to_arg17h" not in label:
            continue
        outer = unique((4,label))
        a,n = trace(outer,label,"21add_single_val_to_arg")
        dest,last = trace(a,n,"15needs_more_vals")
        leaf[last] = dest
    assert set(leaf.values()) == {0x16671a0,0x1667370}
    bindings = []
    for p,k,add,n in fields:
        q = leaf[n] if n in leaf else unique((k,n))
        if k == 2:
            data_check(n,q)
        if k == 9 and n in defs:
            assert rel[q] in pos[n]
        bindings.append(q)
    placed = lib["apply"](v,raw,fields,bindings)
    outputs.append((fields,bindings,placed))
assert outputs[0] == outputs[1]
assert frames[v]["end"] == v+len(placed)
extents({a:frames[a]["end"] for a in [v,0x1630c90,0x16300c0,0x162fc50,0x162f9c0,
                                      0x1636270,0x1636080,0x16671a0,0x1667370]})
target = native(v,len(raw))
assert placed == target
for j,((p,k,add,n),q) in enumerate(zip(fields,bindings,strict=True)):
    bad = bindings.copy()
    bad[j] = next(x for x in leaf.values() if x != q) if n in leaf else q+8
    wrong = lib["apply"](v,raw,fields,bad)
    assert wrong != target
    print("field",p,k,add,n,hex(q),placed[p:p+4].hex(),"rejected",hex(bad[j]))
assert native(v+1,len(raw)) != placed and placed[:-1] != target
parser_sites = {i.address for i in md.disasm(body(0x1630c90),0x1630c90) if i.mnemonic == "call"}
assert {0x163180c,0x1631c90} <= parser_sites
for pc,callee in [(0x163180c,0x16300c0),(0x1631c90,v)]:
    ins, = md.disasm(native(pc,6),pc)
    addr = pc+6+struct.unpack_from("<i",ins.bytes,2)[0]
    assert ins.bytes[:2] == b"\xff\x15" and rel[addr] == callee
    print("incoming",hex(pc),ins.bytes.hex(),hex(addr),hex(callee))
print("placed",placed.hex())
print(json.dumps(dict(id=w["id"], label=name, dependency="clap 2.34.0", va=hex(v),
    size=len(raw), file_offset=hex(v-4096), source_sha256=sha(raw), target_sha256=sha(image),
    raw_equal=sum(x==y for x,y in zip(raw,target)), placed_equal=len(target),
    placed_sha256=sha(placed), masks=[], relocation_offsets=[p for p,*_ in fields]),sort_keys=True))
