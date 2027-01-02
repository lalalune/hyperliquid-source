"""Predict the collector from disjoint bindings before reading its instructions."""
from pathlib import Path
import runpy
import subprocess

if not __debug__:
    raise RuntimeError("assertions required")
packet = Path(__file__).resolve().parent
base = runpy.run_path(str(packet.parent/"argv-parser/check.py"))
globals().update({k:base[k] for k in "image sha native rel windows md extents struct json prior lib".split()})
v = 0x165ae70
bounds = {v:v+693,0x1630c90:0x16352c2,0x1636460:0x1637ad1,0x165dfb0:0x165e513}
print("RE-001 #115",sha(image))


def call(pc):
    raw = native(pc,5)
    if not (raw[0] == 232):
        raise AssertionError()
    dst = pc+5+struct.unpack("<i",raw[1:])[0]
    print(hex(pc),raw.hex(),hex(dst))
    return dst


def linked(a):
    w = windows[a]
    s = w["source"]
    n = w["end"]-a
    data = Path(s["path"]).read_bytes()[s["offset"]:s["offset"]+n]
    if not (sha(data)==s["body_sha256"] and data==native(a,n)):
        raise AssertionError()
    print(hex(a),w["label"],n,sha(data))
    bounds[a] = a+n
    return data


reserve = call(0x1663551)
if not (reserve==0x1660680):
    raise AssertionError()
for a in [0x1663460,reserve,0x165b410,0x1658990,0x1658910]:
    linked(a)
slots = {}
for name,t in [("handle_error",0x141e264),("_rjem_malloc",0x6355830),("_rjem_sdallocx",0x635de30)]:
    (slot,) = [s for s,d in rel.items() if d==t and 0x64df000<=s<0x64ee000]
    slots[name] = slot
    print(name,hex(slot),hex(t),windows[t]["label"])
plt = 0x63f0a50
stub = native(plt,6)
# PLT lies in the executable mapping with the same file delta as .text.
if not (stub[:2]==b"\xff\x25"):
    raise AssertionError()
got = plt+6+struct.unpack("<i",stub[2:])[0]
row, = [x for x in subprocess.check_output(["readelf","-rW","artifacts/node/115/hl-node"]).decode().splitlines()
        if x.startswith(f"{got:016x} ")]
if not ("_Unwind_Resume@" in row and "JUMP_SLOT" in row):
    raise AssertionError()
print(stub.hex(),row)
slots.update({"do_reserve_and_handle":reserve,"OsString":0x1658990,"_Unwind_Resume":plt})


def build(d, owned=False):
    syms = {}
    for path in sorted((d/"target/release/deps").glob("w5_cli*.w5_cli*-cgu.??.rcgu.o")):
        o = prior["NAME"]["Object"](path.read_bytes())
        for s in o.syms:
            if s[4] and s[1]==2:
                syms.setdefault(s[0],[]).append((o,s))
    def definition(n):
        (pair,) = syms[n]
        return pair

    def edge(n,offset,role):
        o,s = definition(n)
        dest, = [r for p,k,add,r in lib["relocations"](o,s) if p==offset and role in r]
        print(n,s[4],offset,dest)
        return dest

    wrapper, = [n for n in syms if "11instantiate17h" in n]
    if owned:
        entry = edge(wrapper,37,"get_matches_from_safe_borrow")
        parser = edge(entry,720,"get_matches_with")
        old = edge(parser,4308,"SpecFromIter")
        obj,sym = definition(old)
        code = obj.symbol_bytes(sym)
        if not (len(code)==723):
            raise AssertionError()
        print("owned",len(code),sha(code))
        return code
    entry = edge(wrapper,41,"get_matches_from_safe_borrow")
    parser = edge(entry,673,"get_matches_with")
    help_fn = edge(parser,9777,"parse_help_subcommand")
    left = edge(parser,4324,"SpecFromIter")
    edge(parser,4371,"SpecFromIter")
    right = edge(help_fn,34,"SpecFromIter")
    o,s = definition(left)
    oo,ss = definition(right)
    if not (left!=right and o is oo and s[2:5]==ss[2:5] and s[4]==693):
        raise AssertionError()
    raw = o.symbol_bytes(s)
    fields = lib["relocations"](o,s)
    if not (len(fields)==9):
        raise AssertionError()
    bindings = []
    for p,k,add,n in fields:
        dest, = [q for key,q in slots.items() if key in n]
        if not (add==-4 and k==(9 if dest>=0x64df000 else 4)):
            raise AssertionError()
        if dest==0x1658990:
            drop,ds = definition(n)
            df = lib["relocations"](drop,ds)
            if not ([r for _,_,_,r in df]==["_rjem_sdallocx"]*2):
                raise AssertionError()
            for alt in [0x1658910,0x1658990]:
                if not (lib["apply"](alt,drop.symbol_bytes(ds),df,[slots["_rjem_sdallocx"]]*2)==native(alt,124)):
                    raise AssertionError()
        bindings.append(dest)
    sizes = {}
    for n,a in [(entry,0x165dfb0),(parser,0x1630c90),(help_fn,0x1636460)]:
        obj,sym = definition(n)
        size = bounds[a]-a
        if not (size!=sym[4]):
            raise AssertionError()
        sizes[hex(a)] = [sym[4],size,sha(obj.symbol_bytes(sym))]
    return raw,fields,bindings,lib["apply"](v,raw,fields,bindings),left,right,sizes,sha((d/"src/main.rs").read_bytes())


old1,old2 = [build(Path(f"work/audit-clap-{j}"),True) for j in (1,2)]
if not (old1==old2):
    raise AssertionError()
one,two = [build(Path(f"work/audit-borrow-{j}")) for j in (1,2)]
if not (one==two):
    raise AssertionError()
raw,fields,bindings,placed,left,right,sizes,probe = one
extents(bounds)
target = native(v,len(placed))
if not (target==placed):
    raise AssertionError()
for j,((p,k,add,n),q) in enumerate(zip(fields,bindings,strict=True)):
    wrong = bindings.copy()
    wrong[j] = 0x1658910 if q==0x1658990 else q+8
    if not (lib["apply"](v,raw,fields,wrong)!=target):
        raise AssertionError()
    print(p,k,add,n,hex(q),placed[p:p+4].hex(),"reject",hex(wrong[j]))
if not (placed[:-1]!=target and placed!=native(v+1,693)):
    raise AssertionError()
if not (call(0x1631f10)==call(0x1636487)==v and call(0x1631f3f)==0x165b410):
    raise AssertionError()
for a,end in [(0x1631f00,0x1631f44),(0x1636474,0x163648c),(v,v+693)]:
    for i in md.disasm(native(a,end-a),a):
        print(hex(i.address),i.bytes.hex(),(i.mnemonic+" "+i.op_str).rstrip())
    if not (i.address+i.size==end):
        raise AssertionError()
print("compiler",raw.hex())
print("placed",placed.hex())
print(json.dumps(dict(label=left,alias=right,va=hex(v),size=len(raw),file_offset=hex(v-4096),
    dependency="rust-alloc",target_sha256=sha(image),probe_sha256=probe,source_sha256=sha(raw),
    raw_equal=sum(a==b for a,b in zip(raw,target)),placed_equal=len(target),placed_sha256=sha(placed),
    masks=[],relocations=[[*r,hex(q)] for r,q in zip(fields,bindings)],
    unmatched_compiler_size_target_size_compiler_sha256=sizes),sort_keys=True))
