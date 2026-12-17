"""Unmodified Rust output for node #115 UserState Serde visitor specializations."""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import runpy
import struct
import sys

HERE = Path(__file__).resolve().parent
TARGET = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
OLD = "RE-002-i3929-harness-same-extent-wave3"
READERS = "RE-002-node115-elf-rmp-message-readers"
# Old HSE3 index, reader record, compiler model, role, differing literal offsets.
SITES = {
    0x283f770: (134, 688, 1311, "visit_bytes", [108]),
    0x284eb40: (140, 756, 1895, "visit_newtype_struct", [98]),
    0x285a340: (142, 824, 1222, "visit_str", [108]),
    0x348f240: (199, 1477, 251, "any_num", [483, 558]),
}


def digest(raw):
    return sha256(raw).hexdigest()


def require(ok, what):
    if not ok:
        raise ValueError(what)


def pinned(path, expected):
    data = path.read_bytes()
    require(digest(data) == expected, str(path))
    return data


def fields(model):
    return [dict(offset=f["offset"], width=4, kind=f["kind"], addend=f["addend"])
            for f in model["fields"]]


def compiler(base, objects, models):
    parser = runpy.run_path(str(base/"RE-001-node115-lock-name/rebuild.py"))
    selected = {bytes.fromhex(models[mid]["body"]):(mid, role) for _,_,mid,role,_ in SITES.values()}
    selected[bytes.fromhex(models[2403]["body"])] = (2403,"any_inner")
    found = {}
    for path in sorted(objects.glob("rmp_message_readers-*.rcgu.o")):
        raw = path.read_bytes()
        if not any(b in raw for b in selected):
            continue
        obj = parser["Object"](raw)
        for fn in obj.syms:
            name, typ, sec, off, size = fn
            if not (typ == 2 and sec and size in (122,112,713,5554)):
                continue
            body = obj.symbol_bytes(fn)
            if body not in selected:
                continue
            mid, role = selected[body]
            require(off == 0 and body == obj.section(sec) and mid not in found, "unique complete STT_FUNC")
            require(all(s in name for s in ("at_1949fc0","UserState","serde_core",role)),
                    "reader symbol")
            rels = sorted(obj.rels(sec))
            fresh = [dict(offset=p,width=4,kind=k,addend=a) for p,k,a,s in rels]
            expected = fields(models[mid])
            if mid == 2403:
                # Three PC32s in the caller refer into a shared table. The reader
                # model splits it into individual tables with addend -4. Require
                # the original object's three actual section offsets here.
                table = {199:896,485:968,544:1868}
                for field in expected:
                    if field["offset"] in table:
                        require(field["kind"] == 2 and field["addend"] == -4, "table model")
                        field["addend"] = table[field["offset"]]
            require(fresh == expected and all(body[p:p+4] == bytes(4)
                    for p,k,a,s in rels), "raw ELF relocation fields")
            found[mid] = (body,name,fresh)
            print(mid, role, digest(raw), path.name)
    require(len(found) == 5, "all compiler symbols")
    return found


def generate(base, objects, registry):
    root = base.parents[1]
    sys.path.insert(0, str(root/"tools"))
    from byte_progress import compare, load_registry
    from elf_index import sections
    from fde_extents import fde_extents

    image = pinned(root/"artifacts/node/115/hl-node", TARGET)
    peer = json.loads(pinned(base/READERS/"records.json",
                     "a963043e700098ce2042279d9c52c35f85b72e8bac4a0fa9cea00a6baa5a0e4a"))
    source = pinned(base/READERS/"bodies.bin",
                    "bc12536bfa6b55d5addc64fab84c7214fc734fa4757ee21ec288648d214884a7")
    models = peer["models"]
    bodies = [bytes.fromhex(m["body"]) for m in models]
    require(b"".join(bodies) == source and peer["target_sha256"] == TARGET, "reader image")
    doc = json.loads(pinned(base/OLD/"census.json",
                    "9fd00a10d71ca2d9bfe4a0589d8fe7b19645be98e2ba803675f660a895699ae8"))
    old = pinned(base/OLD/"bodies.bin",
                 "49bde577b926c9d01e93618c215151f39ba18bcd38e27ac061eb4397ed72f2ed")
    require(doc["target_sha256"] == TARGET and doc["bodies_sha256"] == digest(old), "earlier archive")
    templates = compiler(base, objects, models)
    path = (registry or root/"research/byte-windows.json").resolve()
    live = {w["start"]:w for w in load_registry(path.parents[1], path)["windows"] if w["target"] == "node115"}
    parts = {s["name"]:s for s in sections(image)}
    frames = {f["start"]:f["end"] for f in fde_extents(image)[1] if f["section"] == ".text"}

    def read(name, v, n):
        sec = parts[name]
        i = v-sec["address"]
        require(0 <= i <= sec["size"]-n, "outside "+name)
        p = sec["offset"]+i
        return image[p:p+n]

    # All three reader copies use the same indirect number parser. Direct
    # calls identify the visitor for each copy, even for identical opcodes.
    relas = parts[".rela.dyn"]
    entries = struct.iter_unpack("<QQq",read(".rela.dyn",relas["address"],relas["size"]))
    require([(k,a) for p,k,a in entries if p == 0x64e2e28] == [(8,0x348f240)], "RELA slot")
    caller = models[2403]
    edges = {168:251,3606:1895,3979:1311,4753:1222,4799:1311}
    callers = []
    by_model = {mid:[] for mid in edges.values()}
    for index,v in ((242,0x1949fc0),(1324,0x32e6100),(3905,0x4973dc0)):
        r = peer["records"][index]
        require(v == r["start"] and frames[v] == r["end"] == v+5554 and r["model"] == 2403,
                "UserState caller FDE")
        raw = read(".text",v,5554)
        check = compare(templates[2403][0],raw,templates[2403][2])
        require(digest(raw) == r["sha256"] and check["relocation_qualified"], "caller")
        links = []
        for p,mid in edges.items():
            f, = [x for x in caller["fields"] if x["offset"] == p]
            require(f["role"] == models[mid]["role"] and f["addend"] == -4, "caller model")
            dest = v+p+4+struct.unpack_from("<i",raw,p)[0]
            if mid == 251:
                require(f["kind"] == 9 and dest == 0x64e2e28, "number slot")
                dest = 0x348f240
            else:
                require(f["kind"] == 4, "direct visitor")
            by_model[mid].append(dest)
            links.append(dict(offset=p,model=mid,destination=dest))
        callers.append(dict(start=v,record=index,links=links,target_sha256=digest(raw),
                            compiler_sha256=digest(templates[2403][0])))
    rows = []
    for v,(i, j, mid, role, changed) in SITES.items():
        previous = doc["records"][i]
        reader = peer["records"][j]
        require(reader["start"] == v == previous["start"] and reader["model"] == mid and
                reader["end"] == previous["end"], "peer identity")
        n = previous["end"]-v
        w = live[v]
        require(frames[v] == v+n and n in (122,112,713) and w["dependency"] == "vendored-crates" and
                all(w[k] == previous[k] for k in ("id","start","end","target","component",
                                                  "dependency","target_body_sha256")), "active FDE")
        target = read(".text", v, n)
        require(digest(target) == previous["target_body_sha256"], "target digest")
        p = previous["source_offset"]
        rejected = old[p:p+n]
        require(digest(rejected) == previous["source_body_sha256"], "old compiler bytes")
        earlier = compare(rejected, target, previous["relocations"])
        require(not earlier["relocation_qualified"] and earlier["non_relocation_difference_offsets"] == changed
                and all(earlier[k] == previous[k] for k in ("raw_equal_bytes","equal_non_relocation_bytes",
                                                             "relocation_qualified")), "old negative")

        # Score every candidate on unmodified compiler bytes and its own ELF relocations.
        trials = {k:compare(b, target, fields(models[k])) for k,b in enumerate(bodies) if len(b)==n}
        winners = [k for k in trials if trials[k]["relocation_qualified"]]
        require(winners == [mid], "unique model")
        raw, symbol, rel = templates[mid]
        result = trials[mid]
        require(rel == previous["relocations"] and not result["raw_equal"], "operand boundary")
        require([p for p,(a,b) in enumerate(zip(rejected,raw)) if a!=b] == changed and
                all(raw[p] == 36 for p in changed), "only the discriminants differ")
        require(digest(target) == reader["sha256"] and result["raw_equal_bytes"] == reader["raw_equal"]
                and result["equal_non_relocation_bytes"] == reader["outside"], "peer comparison")
        literal = sorted(set(range(n))-{j for f in rel for j in range(f["offset"],f["offset"]+4)})
        for j in literal:
            bad = bytearray(raw)
            bad[j] ^= 1
            require(not compare(bad, target, rel)["relocation_qualified"], "compiler corruption")
        for shift in (-1,1):
            require(not compare(raw, read(".text",v+shift,n), rel)["relocation_qualified"], "shifted start")
        for j in range(len(rel)):
            require(not compare(raw,target,rel[:j]+rel[j+1:])["relocation_qualified"], "missing field")

        matches = [t for t,u in frames.items() if u-t == n
                   and compare(raw,read(".text",t,n),rel)["relocation_qualified"]]
        require(matches == sorted(set(by_model[mid])) and v == by_model[mid][0], 'caller distinction')
        rows.append(dict(id=w["id"], start=v, end=v+n, dependency="vendored-crates",
                         target_body_sha256=digest(target), source_offset=sum(map(len,bodies[:mid])),
                         source_body_sha256=digest(raw), source_symbol=symbol, relocations=rel,
                         previous_index=i, previous_sha256=digest(rejected), previous_comparison=earlier,
                         trials=trials, case=role, comparison=result, corrupted=len(literal),
                         same_extent_matches=matches, record=j, model=mid))
        print(role, "qualified at", [hex(t) for t in matches], "trials", len(trials))
    totals = {k:sum(r[key]["raw_equal_bytes"] for r in rows)
              for k,key in (("before","previous_comparison"),("after","comparison"))}
    totals.update(bytes=sum(r["end"]-r["start"] for r in rows),
                  literal=sum(r["corrupted"] for r in rows),
                  raw_exact=sum(r["comparison"]["raw_equal"] for r in rows))
    result = dict(target_sha256=TARGET, source_sha256=digest(source), totals=totals,
                  callers=callers, records=rows)
    print("node #115", TARGET)
    print(len(rows),"qualified FDEs",totals)
    return {"comparison.json":(json.dumps(result,separators=(",",":"))+"\n").encode()}


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--objects",type=Path,required=True)
    cli.add_argument("--evidence-root",type=Path,default=HERE.parent)
    cli.add_argument("--registry",type=Path)
    cli.add_argument("--output-dir",type=Path)
    args = cli.parse_args()
    base = args.evidence_root.resolve()
    objects = args.objects
    for name,raw in generate(base,objects,args.registry).items():
        if args.output_dir:
            args.output_dir.mkdir(parents=True,exist_ok=True)
            (args.output_dir/name).write_bytes(raw)
        else:
            require((HERE/name).read_bytes() == raw, "replay "+name)
        print(digest(raw),name)


if __name__ == "__main__":
    main()
