"""RE-008 #3928. Determine which StakingLink names actually fit the two payload families."""
import json
from pathlib import Path
import runpy
import struct
import sys

HERE = Path(__file__).resolve().parent
ITEMS = Path("research/work-items")
prior = runpy.run_path(str(ITEMS / "RE-008-staking-decoder-data-30c6800/verify.py"))
vis, lib, check, sha = (prior[k] for k in ("vis", "lib", "check", "sha"))
BASE = ITEMS / "RE-008-alt-epoch-records"
TAG = 0x32624a0
# Map arms in the order seen in the three-entry variant slice at 0x6491e68.
ARMS = {
    "Requested": (0x31311b0, 0x4bca7f0, 0x3477520, 0x33e1880),
    "TradingUser": (0x30a8750, 0x4a33560, 0x344d1c0, 0x348ae40),
    "StakingUser": (0x338e710, 0x491a300, 0x33d2170, 0x33dcf00),
}


def load(root):
    deps = root/"release/deps"
    objects = [vis["Obj"](p) for p in vis["objects"](deps, "alt_state_decode")]
    found = {}
    for obj in objects:
        for fn in obj.funcs:
            if "StakingLink" in fn[0]:
                check(fn[0] not in found, "multiple definitions")
                found[fn[0]] = obj, fn
    check(len(objects) == 16, "locked build")
    return found


def diagnostic(obj, fn):
    _, kind, sym, add = next(r for r in fn[2] if r[0] == 0x155a)
    check((kind, add) == (2, -4), "expected text PC32")
    i = sym["st_shndx"]
    k, ref, a = obj.relocs[i][0]
    n, = struct.unpack_from("<Q", obj.bytes(i), 8)
    j, start, _ = obj.referent(ref, a)
    check(k == 1 and len(obj.bytes(i)) == 16, "string slice")
    return obj.bytes(j)[start:start+n].decode()


def reference(t, start, p):
    return start+p+4+struct.unpack("<i", t.read(start+p, 4))[0]


# Adapted from the MIT row208 comparison. Some numeric FDEs exceed 128 bytes.
def cfi(node, frame, fn):
    obj, syms, sym, _ = fn
    cie, fde, lsda = lib["unwind"](obj, sym, syms)
    def read_record(addr):
        size, = struct.unpack("<I", node.read(addr,4))
        check(0 < size < 4096, "bounded CFI record")
        return lib["record"](node.read(addr,size+4), 0)
    tc, tf = (read_record(frame[k]) for k in ("cie", "fde"))
    check(frame["fde"]+8+struct.unpack_from("<i", tf, 8)[0] == frame["start"] and
          frame["fde"]+4-struct.unpack_from("<I", tf, 4)[0] == frame["cie"], "FDE links")
    offset = 17
    if lsda:
        check(cie[19:23] == fde[17:21] == bytes(4), "personality and LSDA inputs")
        check(cie[:19]+cie[23:] == tc[:19]+tc[23:], "personality CIE")
        slot = frame["cie"] + 19 + struct.unpack_from("<i", tc, 19)[0]
        check(slot == 0x64efa28 and node.relative(slot) == 0x5cad7b0, "personality")
        check(frame["fde"]+17+struct.unpack_from("<i", tf, 17)[0] == frame["lsda"] and
              node.read(frame["lsda"], len(lsda)) == lsda, "LSDA")
        offset = 21
    else:
        check(cie == tc and frame["lsda"] is None, "plain CIE")
    check(fde[12:17] == tf[12:17] and fde[offset:len(tf)] == tf[offset:] and
          fde[len(tf):] in (b"", bytes(4)), "CFI instructions")
    return dict(cie=cie.hex(), fde=fde.hex(), target_cie=tc.hex(), target_fde=tf.hex(),
                lsda=lsda.hex(), extra_nops=len(fde)-len(tf))


def compare(t, node, frame, obj, fn):
    va = frame["start"]
    name, body, rel, sec, offset = fn
    sym, = obj.st.get_symbol_by_name(name)
    n = len(body)
    check(frame["end"]-va == n == obj.sections[sec].data_size == sym["st_size"] and not offset, "extent")
    native = t.read(va, n)
    mask = {x for p, k, _, a in rel for x in range(p, p+4) if k in (2,4,9)}
    check(len(mask) == len(rel)*4 and not any(body[x] for x in mask), "relocation inputs")
    def fits(data):
        return len(data) == n and all(x == y or i in mask for i,(x,y) in enumerate(zip(body,data)))
    check(fits(native) and not fits(t.read(va+1,n)) and not fits(native[:-1]), "raw comparison and bounds")
    check(not fits(bytes([native[0]^1])+native[1:]), "opcode")
    counts, bad, _ = vis["operand_check"](t,obj,fn,va)
    check(not bad, str(bad))
    function = (obj.st.elffile, obj.st, sym, obj.sections[sec])
    return dict(frame=frame, raw_sha256=sha(body), target_sha256=sha(native),
                raw_equal=sum(x==y for x,y in zip(body,native)), qualified=n-len(mask),
                fields=[[p,k,a] for p,k,_,a in rel], operands=dict(counts),
                unwind=cfi(node,frame,function))


def prove(t, node, frames, root, catalog):
    functions = load(root)
    deps = root/"release/deps"
    method, = [name for p in deps.glob("alt_state_decode_bin-*.serde_core-*.rcgu.o.rcgu.o")
               for name, code, rel, _, _ in vis["Obj"](p).funcs if name.endswith("8Expected3fmt")
               and "10serde_core2deReNt" in name and not rel and code == t.read(prior["FMT"],23)]
    roots = {}
    for obj, fn in functions.values():
        if "any_inner" not in fn[0]:
            continue
        if len(fn[1]) == 1769:
            roots[TAG] = (obj,fn,"tag",[0x33df510])
        elif len(fn[1]) == 6571:
            for variant, (lo,hi,*children) in ARMS.items():
                if diagnostic(obj,fn) == f"struct variant StakingLink::{variant} with 1 element":
                    roots[lo] = roots[hi] = obj,fn,variant,children
    check(set(roots) == set(catalog) | {TAG}, "three pairs and tag")
    rows, data = {}, {}
    for va,(obj,fn,variant,children) in roots.items():
        row = rows[va] = compare(t,node,frames[va],obj,fn)
        row.update(variant=variant, numeric=[], data=[])
        if va != TAG:
            check(row["raw_sha256"] == catalog[va]["body_sha256"] and
                  row["target_sha256"] == catalog[va]["target_body_sha256"], "registered body")
            key = b"trading_user" if variant == "StakingUser" else b"staking_user"
            _, k, ref, add = next(r for r in fn[2] if r[0] == 0x132a)
            i, off, _ = obj.referent(ref, add+4)
            dest = reference(t,va,0x132a)
            check(k == 2 and obj.bytes(i)[off:off+len(key)] == key == t.read(dest,len(key)), "payload field")
            row.update(field=key.decode(), field_va=hex(dest))
        for p,k,s,a in fn[2]:
            i = s["st_shndx"]
            if isinstance(i,int) and obj.sections[i]["sh_flags"] & 1:
                check((k,a,s["st_value"]) == (2,-4,0), "PC32 descriptor")
                addr = reference(t,va,p)
                desc = prior["descriptor"](t,obj,i,addr,method)
                check(data.setdefault(hex(addr),desc) == desc, "consistent descriptor")
                row["data"].append([p,hex(addr)])
            if "any_num" not in s.name:
                continue
            check((k,a) == (9,-4) and fn[1][p-2:p] == b"\xff\x15", "indirect numeric dispatch")
            slot = reference(t,va,p)
            dest = t.rel[slot]
            child = compare(t,node,frames[dest],*functions[s.name])
            check(rows.setdefault(dest,child) == child, "shared numeric helper")
            row["numeric"].append([p,hex(slot),dest])
        check(len(row["data"]) == row["operands"]["relocated-data"], "all descriptors")
        check([d for _,_,d in row["numeric"]] == children, "numeric targets")
    # Follow the tag reader's PLT32 symbol rather than selecting a matching string visitor by size.
    obj, tag, _, _ = roots[TAG]
    _, kind, symbol, add = next(r for r in tag[2] if r[0] == 0x4d7)
    name = (symbol.name or obj.sections[symbol["st_shndx"]].name).removeprefix(".text.")
    reader = reference(t,TAG,0x4d7)
    check((kind,add,reader) == (4,-4,0x468cd50) and "visit_str" in name, "name reader")
    obj, fn = functions[name]
    rows[reader] = compare(t,node,frames[reader],obj,fn)
    _, kind, symbol, add = next(r for r in fn[2] if r[0] == 0x79)
    i = symbol["st_shndx"]
    table = reference(t,reader,0x79)
    check((kind,add,table) == (2,-4,0x6491e68) and obj.bytes(i) == t.read(table,48), "variant lengths")
    check(sorted(obj.relocs[i]) == [0,16,32], "variant pointers")
    for n,variant in enumerate(ARMS):
        k,ref,add = obj.relocs[i][n*16]
        j,off,_ = obj.referent(ref,add)
        check(k == 1 and obj.bytes(j)[off:off+len(variant)] == variant.encode(), "name table")
    rows[reader]["variants"] = list(ARMS)
    check(len(rows) == 15, "duplicate or missing helper")
    for low, high, *_ in ARMS.values():
        check(rows[low]["numeric"] == rows[high]["numeric"], "both copies share slots")
    enum, = [fn for _,fn in functions.values() if "deserialize_enum" in fn[0]]
    check(len(enum[1]) == 546, "same-build caller gap")
    return dict(caller_length=len(enum[1]), records=[rows[a] for a in sorted(rows)], descriptors=data,
                source=sha((root/"src/l/src/small.rs").read_bytes()))


def main():
    check(__debug__, "census requires assertions")
    a,b,control = [Path(p).resolve() for p in sys.argv[1:4]]
    check(len({a,b,control}) == 3, "separate builds")
    t, node = vis["Target"](), lib["Node"]()
    check(sha(t.raw) == lib["NODE"] == vis["SHA"], "node #115")
    frames = {f["start"]:f for f in lib["eh_frame_records"](t.raw)[1]}
    for j,v in enumerate(ARMS):
        at = 0x6491e68 + j*16
        check(t.read(at+8,8) == struct.pack("<Q",len(v)) and t.read(t.rel[at],len(v)) == v.encode(), "tag order")
    addresses = {v for group in ARMS.values() for v in group[:2]}
    old = json.loads((BASE/"census.json").read_text())["windows"]
    catalog = {r["start"]:r for r in old if r["start"] in addresses}
    out = prove(t,node,frames,a,catalog)
    check(out == prove(t,node,frames,b,catalog), "reproducible")
    earlier = load(control)
    wrong, matched = [], set()
    for obj,fn in earlier.values():
        if "any_inner" in fn[0] and len(fn[1]) == 6571:
            for va,r in catalog.items():
                if sha(fn[1]) != r["body_sha256"]:
                    continue
                matched.add(va)
                addr = reference(t,va,0x155a)
                actual = diagnostic(obj,fn)
                expected = out["descriptors"][hex(addr)]["role"]
                if actual != expected:
                    wrong.append([hex(va),actual,expected])
    check(matched == addresses and len(wrong) == 4, "expected four diagnostic mismatches")
    before, = [len(fn[1]) for _,fn in earlier.values() if "any_num" in fn[0] and len(fn[1]) > 700]
    check(before == 969, "old numeric selector")
    out.update(node=lib["NODE"], failures=sorted(wrong), control_selector_length=before,
               lock=sha((BASE/"harness/Cargo.lock").read_bytes()))
    text = json.dumps(out,sort_keys=True,indent=1)+"\n"
    if sys.argv[4:] == ["--write"]:
        (HERE/"records.json").write_text(text)
    check((HERE/"records.json").read_text() == text, "records changed")
    print("RE-008 #3928 StakingLink #115", out["node"])
    print("start length raw_equal outside_fields LSDA numeric")
    for r in out["records"]:
        f = r["frame"]
        print(hex(f["start"]), f["end"]-f["start"], r["raw_equal"], r["qualified"],
              len(r["unwind"]["lsda"])//2, [hex(d) for _,_,d in r.get("numeric",[])])
    print("Old selector numeric length",before)
    for case in sorted(wrong):
        print(*case)
    print("Two builds, descriptor and unwind checks, shifted and shortened ranges and opcode mutations passed")


if __name__ == "__main__":
    main()
