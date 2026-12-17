"""Unmodified Rust output for node #115 VoteGlobalAction and UserState deserialization."""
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
SITES = {
    0x17b68a0: (19, 413, "deserialize_enum", 365, 134),
    0x28bb200: (144, 121, "visit_u8", 107, 36),
}
VOTES = "RE-008-alt-global-votes"
ACTIONS = "RE-010-alt-action-deserializers"
NAMES = "RE-001-node115-first-party-byte-census"
COPIES = {
    0x17b68a0: (0x2871710, 0x2870370),
    0x478ea40: (0x534f7a0, 0x5352b70),
    0x28bb200: (0x643c3f8, 0x292cd10),
    0x43f95b0: (0x6489740, 0x44dc950),
    0x44a7b90: (0x6489740, 0x44dc950),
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


def compiler(base, objects):
    parser = runpy.run_path(str(base/"RE-001-node115-lock-name/rebuild.py"))
    cases = []
    files = sorted(objects.glob("rmp_message_readers-*.rcgu.o"))
    require(files, "reader objects")
    for path in files:
        raw = path.read_bytes()
        obj = parser["Object"](raw)
        for fn in obj.syms:
            name, typ, sec, off, n = fn
            if not (typ == 2 and sec and n in (121,413)):
                continue
            body = obj.symbol_bytes(fn)
            require(off == 0 and body == obj.section(sec), "whole STT_FUNC")
            rels = sorted(obj.rels(sec))
            fields = [dict(offset=p,width=4,kind=k,addend=a) for p,k,a,s in rels]
            require(all(body[p:p+4]==bytes(4) for p,k,a,s in rels), "placeholder")
            role = None
            if n == 413 and all(s in name for s in ("rmp_serde","deserialize_enum","VoteGlobalAction")):
                role = "deserialize_enum"
                names = {p:s[0] for p,k,a,s in rels}
                for p,s in ((213, "13VariantAccess"),(303, "17UnitVariantAccess")):
                    require(all(q in names[p] for q in ("visit_enum","VoteGlobalAction",s)),
                            "compiler visit_enum roles")
            if n == 121 and all(s in name for s in ("at_1949fc0","UserState","visit_u8","rmp_serde")):
                role = "visit_u8"
                p,k,a,table = rels[0]
                require((p,k,a) == (35,2,-4) and obj.symbol_bytes(table) == struct.pack("<QQQQ",0,0,1,0),
                        "compiler expected table")
                (q,k,a,fmt), = obj.rels(table[2])
                require((q,k,a) == (24,1,0) and all(x in fmt[0] for x in
                        ("UserState","at_1949fc0","Expected","fmt")), "compiler Expected::fmt")
            if role:
                print(role, digest(raw), path.name)
            cases.append((body,fields,role,name,path.name))
    require(sorted(role for _,_,role,_,_ in cases if role) == ["deserialize_enum","visit_u8"],
            "one source symbol per test")
    return cases


def generate(base, objects, registry):
    root = base.parents[1]
    sys.path.insert(0, str(root/"tools"))
    from byte_progress import compare, load_registry
    from elf_index import sections
    from fde_extents import fde_extents

    cases = compiler(base,objects)
    image = pinned(root/"artifacts/node/115/hl-node", TARGET)
    archive = {
        VOTES: (json.loads(pinned(base/VOTES/"census.json",
                "2127b7460a2382129e2d558f7c2e2b97b1e88e16a51e177ea3237ecc088d37f4"))["windows"],
                pinned(base/VOTES/"bodies.bin",
                "4ff508bb79e6acdf523118b9e7c48ddeddeb8e43ca600ddb06287fb00458e881")),
        ACTIONS: (json.loads(pinned(base/ACTIONS/"comparison.json",
                  "fb2e9e353ca9e796c3b5c3624675a363b674c21d04794a97251f3af9d4ea8337"))["sources"],
                  pinned(base/ACTIONS/"bodies.bin",
                  "f620622f18f673e9cf08c025fb62bf49470dd084f75253116a3887ef40bfee3e")),
        NAMES: (json.loads(pinned(base/NAMES/"census.json",
                "0b2289270611f6c87289342be31876eed6f41578df31f5ec4cf652b8b5cbcbb8"))["records"],
                pinned(base/NAMES/"bodies.bin",
                "fb48925f9f64b38f5ffd063791180d37fe2cbc49df7b209c1bd6a3aa7bbc33b9")),
    }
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

    # All destinations below are used as observed identity checks only.
    relas = parts[".rela.dyn"]
    entries = struct.iter_unpack("<QQq",read(".rela.dyn",relas["address"],relas["size"]))
    slots = {p:a for p,k,a in entries if k == 8}
    witnesses = []

    def witness(addr, archive_id, i, start, n, terms):
        records, data = archive[archive_id]
        item = records[i]
        require(all(word in item["symbol"] for word in terms), "witness role")
        raw = data[start:start+n]
        target = read(".text",addr,n)
        result = compare(raw,target,item["relocations"])
        require(frames[addr] == addr+n and result["relocation_qualified"] and
                digest(target) == live[addr]["target_body_sha256"], "peer FDE")
        witnesses.append(dict(start=addr,end=addr+n,source=archive_id,index=i,
                              source_sha256=digest(raw),target_sha256=digest(target),
                              comparison=result))
        return raw

    def resolve(v, p):
        return v+p+4+struct.unpack("<i",read(".text",v+p,4))[0]

    def observe(v, role):
        a,b = COPIES[v]
        if role == "deserialize_enum":
            for p,addr in ((213,a),(303,b)):
                require(read(".text",v+p-1,1) == b"\xe8" and resolve(v,p) == addr,
                        "direct visit_enum target")
            require(a != b, "distinct enum arms")
            witness(a,VOTES,146 if v == 0x17b68a0 else 547,157766,5114,
                    ("VoteGlobalAction","visit_enum","::VariantAccess"))
            witness(b,ACTIONS,1606,2334638,5016,("VoteGlobalAction","visit_enum"))
            text = resolve(v,141)
            require(read(".data.rel.ro",text,24) == struct.pack("<QQQ",0,27,37)
                    and read(".rodata",slots[text],27) == b"failed to fill whole buffer",
                    "enum reader IO literal")
        else:
            require(resolve(v,35) == a and read(".data.rel.ro",a,32) == struct.pack("<QQQQ",0,0,1,0)
                    and slots[a+24] == b, "UserState expected table")
            witness(b,NAMES,776 if v == 0x28bb200 else 783,
                    132649 if v == 0x28bb200 else 132824,25,("struct_userstate",))
            require(resolve(b,14) == 0x456830 and read(".text",b+18,5) == b"\xba\x10\0\0\0" and
                    read(".rodata",0x456830,16) == b"struct UserState", "UserState literal")
        return dict(start=v,destinations=[a,b])

    rows = []
    output = bytearray()
    for v,(i,n,role,offset,value) in SITES.items():
        previous = doc["records"][i]
        w = live[v]
        require(frames[v] == v+n and w["dependency"] == "vendored-crates" and
                all(w[k] == previous[k] for k in ("id","start","end","target","component",
                                                  "dependency","target_body_sha256")), "active FDE")
        target = read(".text", v, n)
        require(digest(target) == previous["target_body_sha256"], "target digest")
        p = previous["source_offset"]
        rejected = old[p:p+n]
        require(digest(rejected) == previous["source_body_sha256"], "old compiler bytes")
        earlier = compare(rejected, target, previous["relocations"])
        require(not earlier["relocation_qualified"] and earlier["non_relocation_difference_offsets"] == [offset]
                and all(earlier[k] == previous[k] for k in ("raw_equal_bytes","equal_non_relocation_bytes",
                                                             "relocation_qualified")), "old negative")

        selected, = [k for k,c in enumerate(cases) if c[2] == role]
        raw,rel,_,symbol,path = cases[selected]
        trials = {k:compare(b,target,f) for k,(b,f,*_) in enumerate(cases) if len(b)==n}
        require([k for k,c in trials.items() if c["relocation_qualified"]] == [selected],
                "unique qualifying function")
        result = trials[selected]
        require(rel == previous["relocations"] and not result["raw_equal"], "operand boundary")
        require([p for p,(a,b) in enumerate(zip(rejected,raw)) if a!=b] == [offset] and
                raw[offset] == value, "only the result tag differs")
        if role == "deserialize_enum":
            require(raw == witness(0x478ea40,ACTIONS,86,1488588,413,("deserialize_enum",)),
                    "independent enum archive")
        else:
            require(raw == bodies[585] and "UserState" in models[585]["role"] and
                    "visit_u8" in models[585]["role"], "reader archive")
        literal = sorted(set(range(n))-{j for f in rel for j in range(f["offset"],f["offset"]+4)})
        for j in literal:
            bad = bytearray(raw)
            bad[j] ^= 1
            require(not compare(bad, target, rel)["relocation_qualified"], "compiler corruption")
        for shift in (-1,1):
            require(not compare(raw, read(".text",v+shift,n), rel)["relocation_qualified"], "shifted start")
        for j in range(len(rel)):
            require(not compare(raw,target,rel[:j]+rel[j+1:])["relocation_qualified"], "missing field")

        matches = sorted(t for t,u in frames.items() if u-t == n
                         and compare(raw,read(".text",t,n),rel)["relocation_qualified"])
        require(matches == sorted(t for t in COPIES if frames[t]-t == n), "peer set")
        seen = [observe(t,role) for t in matches]
        require(COPIES[v] not in [COPIES[t] for t in matches if t != v], "ambiguous copy")
        rows.append(dict(id=w["id"], start=v, end=v+n, dependency="vendored-crates",
                         target_body_sha256=digest(target), source_offset=len(output),
                         source_body_sha256=digest(raw), source_symbol=symbol, relocations=rel,
                         previous_index=i, previous_sha256=digest(rejected), previous_comparison=earlier,
                         trials=trials, case=role, comparison=result, corrupted=len(literal),
                         same_extent_matches=seen, selected=selected))
        output.extend(raw)
        print(role, "qualified at", [hex(t) for t in matches], "trials", len(trials))
    totals = {k:sum(r[key]["raw_equal_bytes"] for r in rows)
              for k,key in (("before","previous_comparison"),("after","comparison"))}
    totals.update(bytes=sum(r["end"]-r["start"] for r in rows),
                  literal=sum(r["corrupted"] for r in rows),
                  raw_exact=sum(r["comparison"]["raw_equal"] for r in rows))
    result = dict(target_sha256=TARGET, source_sha256=digest(output), totals=totals,
                  witnesses=witnesses, records=rows,
                  candidates=[dict(sha256=digest(b),symbol=s,path=p) for b,_,_,s,p in cases])
    print("node #115", TARGET)
    print(len(rows),"qualified FDEs",totals)
    return {"bodies.bin":bytes(output),"comparison.json":(json.dumps(result,separators=(",",":"))+"\n").encode()}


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
