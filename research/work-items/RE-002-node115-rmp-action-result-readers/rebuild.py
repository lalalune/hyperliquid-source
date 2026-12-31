"""Post-ThinLTO Rust action reader candidates against complete #115 FDEs."""
import argparse
from collections import Counter, defaultdict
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
HSE = {
    1: ("census","a0f9ec4bf74ba8482d995cf1cd2d9c840e880ed7c52bfc872291e463311321cf",
        "01766d1b81aa41e9eef0f90ca444834740834f6f6b18c74a5d14c208c6b86ae3"),
    2: ("wave2","41c6b3bb0ec561d5d4c9395350420bf18436a03c4da2e3fe5e96cbeee33c64c2",
        "b7016cd659bbbb8b289cef467e3db9b6a5942a1a4f49049626ec9adb711eb0f0"),
    3: ("wave3","9fd00a10d71ca2d9bfe4a0589d8fe7b19645be98e2ba803675f660a895699ae8",
        "49bde577b926c9d01e93618c215151f39ba18bcd38e27ac061eb4397ed72f2ed"),
}
VOTES = "RE-008-alt-global-votes"
ACTIONS = "RE-010-alt-action-deserializers"
DIRECT = "RE-010-i3912-direct-action-decoders"
AUDIT = "RE-005-node115-reuse-callee-audit"
SITES = {
    0x17ba4c0:(3,20,413), 0x17f9370:(2,102,291), 0x2f7dc40:(2,486,291),
    0x188cbb0:(2,119,253), 0x1d94c30:(1,892,83), 0x22a8690:(1,923,437)
}
NAMES = {
    413:("rmp_serde","deserialize_enum","SetBole"),
    291:("ExtDeserializer","deserialize_any","NonZeroVisitor","NonZero<u32>"),
    253:("drop_in_place","Result<","Vec<","UnvalidatedNamedOutcomeTemplateInstance","rmp_serde"),
    83:("drop_in_place","Result<","SetBole","serde_json"),
    437:("Option<","RawRateCurve","serde_json","StrRead"),
}
CALLS = {413:[213,303,320,395,403,409],291:[170,228,250,275],253:[62,113,166,206,235,243,249],
         83:[17,40,52,71,79],437:[272,397,433]}
MATCHES = {413:[0x17ba4c0,0x478a640],291:[0x17f9370,0x2f7dc40,0x47d07d0],
           253:[0x188cbb0,0x48614e0],83:[0x1d94c30],437:[0x22a8690,0x4519bc0]}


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
    cases = defaultdict(Counter)
    selected = defaultdict(list)
    witness = defaultdict(dict)
    data = {}
    for path in sorted(objects.glob("direct-*.rcgu.o")):
        raw = path.read_bytes()
        if not raw.startswith(b"\x7fELF"):
            continue
        obj = parser["Object"](raw)
        for fn in obj.syms:
            name,typ,sec,off,n = fn
            if not sec or not n:
                continue
            if typ == 1 and name.startswith("anon.") and n <= 128:
                data[name] = obj.symbol_bytes(fn),[(p-off,k,a,s[0]) for p,k,a,s in obj.rels(sec)
                                                  if off <= p < off+n]
            if typ != 2 or n not in (*NAMES,1902,5387):
                continue
            rels = sorted((p,k,a,(parser["name"](obj,s),*s[1:])) for p,k,a,s in obj.rels(sec))
            body = obj.symbol_bytes(fn)
            require(off==0 and body==obj.section(sec), "whole compiler function")
            if n in NAMES:
                cases[n][body,tuple((p,k,a) for p,k,a,s in rels)] += 1
                if not any(t in name for t in ("SetBole","NonZeroVisitor",
                                                "UnvalidatedNamedOutcomeTemplateInstance","RawRateCurve")):
                    continue
                symbol = demangle(name)
                if all(x in symbol for x in NAMES[n]):
                    require(all(body[p:p+4] == bytes(4) for p,k,a,s in rels), "placeholder")
                    table = []
                    if n == 253:
                        table_symbol, = [s for p,k,a,s in rels if p == 81]
                        for p,k,a,s in sorted(obj.rels(table_symbol[2])):
                            require(k==2 and s[2]==sec, "jump table section")
                            table.append(a-p)
                        require(table == [94,94,170,170,170,135,135], "jump table arms")
                    selected[n].append((name,symbol,body,rels,table))
            elif (n == 1902 and "UnvalidatedNamedOutcomeTemplateInstance" in name or
                  n == 5387 and "RawRateCurve" in name):
                witness[n][name] = body,rels
    for n in NAMES:
        require(len(selected[n])==2 and len({(symbol,b,tuple((p,k,a) for p,k,a,s in f))
                for _,symbol,b,f,_ in selected[n]})==1, "source copies")
        for name,symbol,body,rels,table in selected[n]:
            labels = {p:s[0] for p,k,a,s in rels}
            if n == 413:
                require("13VariantAccess" in labels[213] and "17UnitVariantAccess" in labels[303] and
                        all("SetBole" in labels[p] for p in (213,303)), "SetBole access paths")
            if n == 291:
                desc,refs = data[labels[206]]
                (p,k,a,q), = refs
                require(desc==struct.pack("<QQQQ",0,0,1,0) and (p,k,a)==(24,1,0) and
                        "NonZero<u32>" in demangle(q) and "Expected" in q, "nonzero expectation")
            if n == 437:
                require(data[labels[244]][0] == b"RawRateCurve" and labels[272] in witness[5387],
                        "RawRateCurve identity")
            if n == 253:
                require(any([p for p,k,a,s in links if s[0] == name] == [1841,1856,1884]
                            for _,links in witness[1902].values()), "three cleanup calls")
        print(n,len(selected[n]),"selected",sum(cases[n].values()),"same size",digest(selected[n][0][2]))
    return selected,cases,witness


def generate(base,objects):
    root = base.parents[1]
    sys.path.insert(0,str(root/"tools"))
    from byte_progress import compare
    from elf_index import sections
    from fde_extents import fde_extents
    candidates,trials,extra = collect(base,objects)
    image = pinned(root/"artifacts/node/115/hl-node",TARGET)
    history = {}
    for phase,(label,h1,h2) in HSE.items():
        packet = base/("RE-002-i3929-harness-same-extent-"+label)
        history[phase] = (json.loads(pinned(packet/"census.json",h1))["records"],
                          pinned(packet/"bodies.bin",h2))
    archive = {
        VOTES: (json.loads(pinned(base/VOTES/"census.json",
                "2127b7460a2382129e2d558f7c2e2b97b1e88e16a51e177ea3237ecc088d37f4"))["windows"],
                pinned(base/VOTES/"bodies.bin",
                "4ff508bb79e6acdf523118b9e7c48ddeddeb8e43ca600ddb06287fb00458e881")),
        ACTIONS: (json.loads(pinned(base/ACTIONS/"comparison.json",
                  "fb2e9e353ca9e796c3b5c3624675a363b674c21d04794a97251f3af9d4ea8337"))["sources"],
                  pinned(base/ACTIONS/"bodies.bin",
                  "f620622f18f673e9cf08c025fb62bf49470dd084f75253116a3887ef40bfee3e")),
        DIRECT: (json.loads(pinned(base/DIRECT/"comparison.json",
                 "6e8915ea00c595c951224ea984dd7b2b59820f1a454a49de09e451decccc97be"))["sources"],
                 pinned(base/DIRECT/"bodies.bin",
                 "ba604ac834526741e767b7690351d393e02cf6dc7f63c37cef84f6fedf33b3b6")),
    }
    parts = {s["name"]:s for s in sections(image)}
    frames = {f["start"]:f["end"] for f in fde_extents(image)[1] if f["section"]==".text"}

    def read(section,v,n):
        s = parts[section]
        d = v-s["address"]
        require(0<=d<=s["size"]-n,"ELF bounds")
        start = s["offset"]+d
        return image[start:start+n]

    s = parts[".rela.dyn"]
    relas = struct.iter_unpack("<QQq",read(".rela.dyn",s["address"],s["size"]))
    slots = {p:a for p,k,a in relas if k == 8}
    audit = runpy.run_path(str(base/AUDIT/"audit.py"))
    elf = audit["Image"](image)
    direct = elf.operand
    elf.operand = lambda start,p:slots.get(direct(start,p),direct(start,p))
    witnesses = []
    edges = []

    def check(v,n,body,rel,origin):
        target = read(".text",v,n)
        score = compare(body,target,rel)
        require(frames[v]==v+n and score["relocation_qualified"], "complete witness "+hex(v))
        witnesses.append(dict(start=v,end=v+n,role=origin,target_sha256=digest(target),
                              source_sha256=digest(body),comparison=score))

    def archived(v,n,packet,i,word):
        items,pool = archive[packet]
        item = items[i]
        require(word in item["symbol"], "archived role")
        off = item["offset"] if packet!=ACTIONS else item["source_offset"]
        check(v,n,pool[off:off+n],item["relocations"],[packet,i])
        return item

    def call(v,p,t):
        require(read(".text",v+p-1,1)==b"\xe8" and direct(v,p)==t, "call "+hex(v))
        edges.append(dict(start=v,offset=p,destination=t))

    # A named 5,114-byte visitor reaches the enum reader. Its two access
    # methods are distinct, including at the already registered third copy.
    archived(0x2871710,5114,VOTES,146,"VoteGlobalAction")
    call(0x2871710,684,0x17ba4c0)
    for v,t,u,i in ((0x17ba4c0,0x286ac90,0x286c690,141),(0x478a640,0x534c450,0x534d7c0,542)):
        call(v,213,t)
        call(v,303,u)
        archived(t,1747,VOTES,i,"SetBole")
        archived(u,831,VOTES,i+1,"SetBole")

    for v,t in ((0x17c1880,0x17f9370),(0x2f61fe0,0x2f7dc40)):
        archived(v,759,DIRECT,1,"Deserializer")
        call(v,679,t)
    for v,fmt in ((0x17f9370,0x26a1680),(0x2f7dc40,0x38dbaa0),(0x47d07d0,0x59426b0)):
        table = direct(v,206)
        require(read(".data.rel.ro",table,32)==struct.pack("<QQQQ",0,0,1,0) and
                slots[table+24]==fmt and frames[fmt]==fmt+25 and direct(fmt,14)==0x9451ad and
                read(".rodata",0x9451ad,13)==b"a nonzero u32" and
                read(".text",fmt+18,5)==b"\xba\x0d\0\0\0", "u32 expected literal")
        require(read(".rodata",direct(v,262),15)==b"\x0finvalid value:", "extension message")
        edges.append(dict(start=v,offset=206,table=table,formatter=fmt,literal=0x9451ad))

    # The cleanup also agrees on the seven jump destinations. They do
    # not supply a single byte to the code comparison.
    for v in MATCHES[253]:
        table = direct(v,81)
        arms = [table+value-v for value, in struct.iter_unpack("<i",read(".rodata",table,28))]
        require(arms==candidates[253][0][-1], "relative cleanup arms")
        edges.append(dict(start=v,offset=81,table=table,destinations=arms))
    for p in (1841,1856,1884):
        call(0x1af4260,p,0x188cbb0)
    for n,v in ((1902,0x1af4260),(5387,0x1e889a0)):
        require(len(extra[n])==2, "compiler witness copies")
        for name,(body,links) in extra[n].items():
            check(v,n,body,fields(links),demangle(name))
    parent = archived(0x1df8ae0,8561,ACTIONS,424,"VariantAccess")
    symbols = {f["offset"]:s[1] for f,s in zip(parent["relocations"],parent["refers"]) if s[0]=="symbol"}
    for p in (8298,8319,8340,8361):
        require("SetBole" in symbols[p] and "serde_json" in symbols[p], "SetBole result cleanup")
        call(0x1df8ae0,p,0x1d94c30)
    for p in (1455,4704):
        require("option..Option" in symbols[p], "optional payload")
        call(0x1df8ae0,p,0x22a8690)
    for v,t,n in ((0x22a8690,0x1e889a0,5387),(0x4519bc0,0x4020700,5469)):
        require(read(".rodata",direct(v,244),12)==b"RawRateCurve" and frames[t]==t+n, "curve reader")
        call(v,272,t)

    records, audits, code = [], [], bytearray()
    for v,(phase,index,n) in SITES.items():
        item = history[phase][0][index]
        obj_name,symbol,body,links,_ = candidates[n][0]
        rel = fields(links)
        target = read(".text",v,n)
        require(item["start"]==v and item["end"]==v+n==frames[v] and item["relocations"]==rel and
                item["target_body_sha256"]==digest(target), "old identity")
        p = item["source_offset"]
        old = history[phase][1][p:p+n]
        before = compare(old,target,rel)
        require(digest(old)==item["source_body_sha256"] and not before["relocation_qualified"]
                and before["raw_equal_bytes"]==item["raw_equal_bytes"], "old mismatch")
        result = compare(body,target,rel)
        changes = [i for i,(a,b) in enumerate(zip(old,body)) if a!=b]
        require(changes==before["non_relocation_difference_offsets"] and result["relocation_qualified"]
                and not result["raw_equal"], "compiler correction")
        comparisons,eligible = [],[]
        for (raw,rs),count in sorted(trials[n].items()):
            fs = [dict(offset=p,kind=k,addend=a,width=4) for p,k,a in rs]
            score = compare(raw,target,fs)
            if score["relocation_qualified"]:
                eligible.append(raw)
            comparisons.append(dict(sha256=digest(raw),copies=count,comparison=score))
        require(eligible==[body], "sole compiler candidate")
        matches = sorted(t for t,u in frames.items() if u==t+n and
                         compare(body,read(".text",t,n),rel)["relocation_qualified"])
        require(matches==MATCHES[n], "all complete qualifying FDEs")
        if v==matches[0]:
            for t in matches[1:]:
                checked = [audit["site"](elf,t,v,f,dict((p,demangle(s[0])) for p,k,a,s in links)[f["offset"]])
                           for f in rel if f["offset"] in CALLS[n]]
                failed = [x["offset"] for x in checked if x["result"] in audit["FAIL"]]
                require(failed==([272] if t==0x4519bc0 else []), "reused callee verdicts")
                require(not failed or t not in SITES, "failed peer not eligible")
                audits.append(dict(start=v,peer=t,sites=checked,rejected=bool(failed)))
        literals = sorted(set(range(n))-{p+i for p,k,a,s in links for i in range(4)})
        for q in literals:
            bad = bytearray(body)
            bad[q] ^= 1
            require(not compare(bad,target,rel)["relocation_qualified"], "literal change")
        for j in range(len(rel)):
            require(not compare(body,target,rel[:j]+rel[j+1:])["relocation_qualified"], "omitted field")
        for shift in (-1,1):
            require(not compare(body,read(".text",v+shift,n),rel)["relocation_qualified"], "shift")
        records.append(dict(id=item["id"],start=v,end=v+n,dependency=item["dependency"],
                       phase=phase,previous_index=index,previous_sha256=digest(old),previous_comparison=before,
                       source_symbol=symbol,source_body_sha256=digest(body),source_offset=len(code),
                       target_body_sha256=digest(target),relocations=rel,comparison=result,
                       trials=comparisons,changed=changes,matches=matches))
        code.extend(body)
    totals = {k:sum(r[key]["raw_equal_bytes"] for r in records)
              for k,key in (("before","previous_comparison"),("after","comparison"))}
    totals.update(bytes=len(code),literal=sum(r["comparison"]["equal_non_relocation_bytes"] for r in records),
                  raw_exact=sum(r["comparison"]["raw_equal"] for r in records))
    out = dict(target_sha256=TARGET,source_sha256=digest(code),totals=totals,witnesses=witnesses,
               edges=edges,callees=audits,records=records)
    print("node #115",TARGET,len(records),"qualified",totals)
    return {"bodies.bin":bytes(code),"comparison.json":(json.dumps(out,separators=(",",":"), sort_keys=True)+"\n").encode()}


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
