"""Resolve the three native decoder paths of a shared JSON SeqAccess body."""

import argparse
from hashlib import sha256
import json
from pathlib import Path
import re
import runpy
import struct
import subprocess
import sys

HERE = Path(__file__).resolve().parent
TARGET = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
HSE = "RE-002-i3929-harness-same-extent-wave2"
AUDIT = "RE-005-node115-reuse-callee-audit"
SITES = {
    0x1d6f5b0:(137, "BookSide", [(0x1eb2650,7590,5466,7181),(0x1f268b0,7590,5466,7181)]),
    0x1d708b0:(143, "bool", [(0x1ec1710,11587,10247,10855),(0x1e6b000,6926,4964,6420)]),
    0x1d70ce0:(144, "VoteSide", [(0x1ec1710,11587,10281,10855)]),
    0x3eecbf0:(None, "VoteSide", [(0x3feb630,13315,12032,4194)]),
    0x3eed080:(None, "BookSide", [(0x3fe29b0,7680,5556,7271),(0x4068410,7680,5556,7271)]),
    0x3ef1130:(None, "bool", [(0x3feb630,13315,11992,4194)]),
}
TABLES = {"BookSide": ((128,206),(229,198)), "VoteSide": ((128,214),(229,295))}
WORDS = {"BookSide":["B","Bid","A","Ask"],"VoteSide":["D","U"]}


def digest(raw):
    return sha256(raw).hexdigest()


def require(ok, what):
    if not ok:
        raise ValueError(what)


def pinned(path, expected):
    data = path.read_bytes()
    require(digest(data) == expected, str(path))
    return data


def demangle(name):
    raw = subprocess.check_output(["c++filt","-s","rust",name]).decode().strip()
    # Ignore the Rust crate disambiguator, as in the original census.
    return re.sub(r"\[[0-9a-f]+\]","",raw)


def fields(links):
    return [dict(offset=p,width=4,kind=k,addend=a) for p,k,a,s in links]


def collect(base,objects):
    parser = runpy.run_path(str(base/"RE-001-node115-lock-name/rebuild.py"))
    methods = {}
    data = {}
    for path in sorted(objects.glob("tuple_readers-*.rcgu.o")):
        raw = path.read_bytes()
        if not raw.startswith(b"\x7fELF"):
            continue
        obj = parser["Object"](raw)
        for fn in obj.syms:
            name,k,sec,off,n = fn
            if k==1 and n in (32,64) and sec:
                data[name] = obj,fn
            if k!=2 or not sec or not n:
                continue
            if n not in (109,303,473,641,361,491,295,413):
                continue
            require(not off and obj.section(sec)==obj.symbol_bytes(fn),"whole STT_FUNC")
            links = sorted((p,k,a,(parser["name"](obj,s),*s[1:])) for p,k,a,s in obj.rels(sec))
            require(name not in methods,"duplicate compiler method")
            methods[name] = obj.symbol_bytes(fn),links
    return methods,data


def generate(base,objects):
    root=base.parents[1]
    sys.path.insert(0,str(root/"tools"))
    from byte_progress import compare
    from elf_index import sections
    from fde_extents import fde_extents
    pinned(HERE/"probe/Cargo.toml","b9fe3e75f7b5e32f1a1814ea5eecbf32aacefea41c154268cce23816aa849aac")
    pinned(HERE/"probe/Cargo.lock","acf5c5178477ef71063e37457d7a8a372e2581da5bba5393abc7d2af29c8a5e7")
    pinned(HERE/"probe/src/main.rs","5d893e7bf440cad45c815c0edc268a3a831e72e9edbb988c4f54cbc42ee5bf72")
    old = json.loads(pinned(base/HSE/"census.json",
        "41c6b3bb0ec561d5d4c9395350420bf18436a03c4da2e3fe5e96cbeee33c64c2"))["records"]
    archive = pinned(base/HSE/"bodies.bin",
        "b7016cd659bbbb8b289cef467e3db9b6a5942a1a4f49049626ec9adb711eb0f0")
    image = pinned(root/"artifacts/node/115/hl-node",TARGET)
    parts = {s["name"]:s for s in sections(image)}
    frames = {f["start"]:f["end"] for f in fde_extents(image)[1] if f["section"]==".text"}

    def read(section,v,n):
        s = parts[section]
        d = v-s["address"]
        require(0<=d<=s["size"]-n,"ELF bounds")
        start = s["offset"]+d
        return image[start:start+n]

    def address(v,p):
        return v+p+4+struct.unpack("<i",read(".text",v+p,4))[0]

    def call(v,p):
        require(read(".text",v+p-1,1)==b"\xe8", "direct call")
        return address(v,p)

    s = parts[".rela.dyn"]
    relas = struct.iter_unpack("<QQq",read(".rela.dyn",s["address"],s["size"]))
    slots = {p:a for p,k,a in relas if k == 8}


    audit = runpy.run_path(str(base/AUDIT/"audit.py"))
    elf = audit["Image"](image)
    elf.operand = lambda start,p:slots.get(address(start,p),address(start,p))
    methods,data = collect(base,objects)
    symbols = {}
    for name,(body,links) in methods.items():
        if len(body)!=109 or "next_element" not in name:
            continue
        symbol = demangle(name)
        t = symbol.split("::next_element::<")[-1].removesuffix(">").removeprefix("tuple_readers::")
        require(t not in symbols and "StrRead" in symbol and
                [(p,k,a) for p,k,a,s in links]==[(19,4,-4),(66,4,-4)]
                and all(body[p:p+4]==bytes(4) for p,k,a,s in links),"unmodified sequence method")
        symbols[t] = name
    require(set(symbols)==set(WORDS)|{"bool"},"three compiler types")
    body, = {methods[name][0] for name in symbols.values()}
    rel = fields(methods[symbols["bool"]][1])
    starts = sorted(v for v,e in frames.items() if e==v+109)
    scores = [compare(body,read(".text",v,109),rel) for v in starts]
    matches = [v for v,r in zip(starts,scores) if r["relocation_qualified"]]
    require(len(starts)==202 and matches==list(SITES),"complete FDE cohort")

    def ref(name,off):
        s, = [s[0] for p,k,a,s in methods[name][1] if p==off]
        return s

    def witness(v,name):
        code,links = methods[name]
        require(v in frames,"missing callee")
        target = read(".text",v,frames[v]-v)
        score = compare(code,target,fields(links)) if len(code)==len(target) else None
        return dict(start=v,end=frames[v],symbol=demangle(name),source_sha256=digest(code),
                    target_sha256=digest(target),source_bytes=len(code),comparison=score)

    def qualified(test):
        return test["comparison"] is not None and test["comparison"]["relocation_qualified"]

    def test(v,t):
        name = symbols[t]
        first,second = ref(name,19),ref(name,66)
        u = call(v,66)
        has = witness(call(v,19),first)
        item = witness(u,second)
        require("has_next_element" in has["symbol"] and qualified(has),"stream predicate")
        trial = dict(candidate=demangle(name),has_next=has,decoder=item)
        if not qualified(item):
            trial["reject"] = "item decoder differs"
            return trial
        if t=="bool":
            require("BoolVisitor" in item["symbol"],"boolean decoder")
            table = address(u,424)
            fmt = slots[table+24]
            require(read(".data.rel.ro",table,32)==struct.pack("<QQQQ",0,0,1,0) and frames[fmt]==fmt+25
                    and read(".text",fmt,14).hex()=="488b3e488b4608488b4018488d35"
                    and read(".text",fmt+18,7).hex()=="ba09000000ffe0"
                    and read(".rodata",address(fmt,14),9)==b"a boolean","boolean Expected")
            trial.update(table=table,formatter=fmt,words=["a boolean"])
            return trial
        require(t in item["symbol"],"side decoder")
        variants = []
        for operand,field in TABLES[t]:
            peer = ref(second,operand)
            dst = call(u,operand)
            variants.append(witness(dst,peer))
        trial["variants"] = variants
        if not all(map(qualified,variants)):
            trial["reject"] = "enum access paths differ"
            return trial
        slots_seen = set()
        for (operand,field),peer in zip(TABLES[t],variants):
            require("variant_seed" in peer["symbol"] and t in peer["symbol"],"enum access")
            obj,table = data[ref(ref(second,operand),field)]
            addr = address(peer["start"],field)
            slots_seen.add(addr)
            words = WORDS[t]
            pairs = b"".join(struct.pack("<QQ",0,len(w)) for w in words)
            require(read(".data.rel.ro",addr,len(pairs))==obj.symbol_bytes(table)==pairs,
                    "variant table shape")
            rels = sorted(obj.rels(table[2]))
            require([(i,k,a) for i,k,a,s in rels]==[(i*16,1,0) for i in range(len(words))],
                    "variant pointer fields")
            for (p,k,a,s),word in zip(rels,words):
                require(read(".rodata",slots[addr+p],len(word))==obj.symbol_bytes(s)==word.encode(),
                        "ordered variant name")
        require(len(slots_seen)==1,"shared variant names")
        trial.update(table=addr,words=words)
        return trial

    rows,controls,peers = [],[],[]
    for v,(index,t,callers) in SITES.items():
        trials = {name:test(v,name) for name in sorted(symbols)}
        require([name for name,r in trials.items() if "reject" not in r]==[t],"unique call path")
        target = read(".text",v,109)
        score = compare(body,target,rel)
        require(score["relocation_qualified"] and not score["raw_equal"],"unlinked comparison")
        observed = []
        for caller,n,p,q in callers:
            require(frames[caller]==caller+n and call(caller,p)==v,"direct caller")
            addr = address(caller,q)
            literal = ("struct OrderCore with 9 elements" if t=="BookSide" else
                       "struct VoteGlobalVaultModification with 9 elements" if n==6926 else
                       "struct Vault with 13 elements")
            require(read(".data.rel.ro",addr,16)==struct.pack("<QQ",0,len(literal)) and
                    read(".rodata",slots[addr],len(literal))==literal.encode(),"caller descriptor")
            observed.append(dict(start=caller,end=caller+n,call=p,descriptor=q,literal=literal))
        row = dict(start=v,end=v+109,role=t,symbol=demangle(symbols[t]),source_offset=0,
                   target_body_sha256=digest(target),source_body_sha256=digest(body),comparison=score,
                   relocations=rel,callers=observed,alternatives=trials)
        if index is None:
            controls.append(row)
            continue
        prev = old[index]
        off = prev["source_offset"]
        before = archive[off:off+109]
        prior = compare(before,target,rel)
        require(prev["start"]==v and prev["end"]==v+109 and prev["target_body_sha256"]==digest(target)
                and prev["source_body_sha256"]==digest(before) and prev["relocations"]==rel and
                prior["non_relocation_difference_offsets"]==[100] and prior["raw_equal_bytes"]==102
                and score["raw_equal_bytes"]==103 and body[100]==2,"original option niche")
        row.update(id=prev["id"],phase=2,dependency=prev["dependency"],previous_index=index,
                   previous_sha256=digest(before),previous_comparison=prior)
        rows.append(row)
        for i in range(109):
            if 19<=i<23 or 66<=i<70:
                continue
            bad = bytearray(body)
            bad[i] ^= 1
            require(not compare(bytes(bad),target,rel)["relocation_qualified"],"corruption")
        for field in rel:
            require(not compare(body,target,[field])["relocation_qualified"],"omitted field")
        for u in (v-1,v+1):
            require(not compare(body,read(".text",u,109),rel)["relocation_qualified"],"shifted FDE")

    for row in rows:
        v,t = row["start"],row["role"]
        for other in controls:
            u = other["start"]
            for field in rel:
                p = field["offset"]
                detail = audit["site"](elf,u,v,field,demangle(ref(symbols[t],p)))
                if p==66 and (t=="bool")!=(other["role"]=="bool"):
                    require(detail["result"]=="fde-size-differs","different enum/boolean payloads")
                else:
                    require(detail["result"] in ("same-address","identical-body","displacement-only"),
                            "matching callee shapes")
                peers.append(dict(start=v,control=u,same_payload=t==other["role"],**detail))
    require(len(peers)==18 and len(rows)==len(controls)==3,"audit counts")
    report = dict(target_sha256=TARGET,source_sha256=digest(body),records=rows,controls=controls,
                  peer_checks=peers,domain=starts,domain_raw_equal_bytes=[s["raw_equal_bytes"] for s in scores],
                  qualified_starts=matches)
    print("node #115",TARGET,"3 symbols, 202 FDEs, 6 matches, 3 controls")
    print("306 to 309 of 327 raw, 303/303 literals, 6 unresolved compiler fields")
    print("9 caller sites, 18 payload trials, 18 callee checks including 4 size differences")
    print("Rejected 303 corruptions, 6 omitted fields, 6 shifted extents, 12 wrong assignments")
    return {"comparison.json":(json.dumps(report,separators=(",",":"), sort_keys=True)+"\n").encode(),
            "bodies.bin":body}


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--objects",type=Path,required=True)
    cli.add_argument("--evidence-root",type=Path,default=HERE.parent)
    cli.add_argument("--output-dir",type=Path)
    args = cli.parse_args()
    base = args.evidence_root.resolve()
    objects = args.objects
    for name,raw in generate(base,objects).items():
        if args.output_dir:
            args.output_dir.mkdir(parents=True,exist_ok=True)
            (args.output_dir/name).write_bytes(raw)
        else:
            require((HERE/name).read_bytes() == raw, "replay "+name)
        print(digest(raw),name)


if __name__ == "__main__":
    main()
