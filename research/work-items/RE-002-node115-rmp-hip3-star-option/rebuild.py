"""Verify the option visitor and its HIP-3 state reader on node #115."""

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
HSE = "RE-002-i3929-harness-same-extent-census"
AUDIT = "RE-005-node115-reuse-callee-audit"
DEX = "RE-007-node115-dex-registry-identity-batch-"
CASES = {
    0x22a3a80: (0x1c31270,0x641ccb0,0x193bac0,9,29),
    0x451cae0: (0x33900c0,0x64622f0,0x3205ae0,11,0),
    0x4d42b50: (0x4ae7bd0,0x6497718,0x49545d0,9,188),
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


def demangle(name):
    raw = subprocess.check_output(["c++filt","-s","rust",name]).decode().strip()
    raw = re.sub(r"\.llvm\.\d+$","",raw)
    # Ignore the Rust crate disambiguator, as in the original census.
    return re.sub(r"\[[0-9a-f]+\]","",raw)


def fields(links):
    return [dict(offset=p,width=4,kind=k,addend=a) for p,k,a,s in links]


def collect(base,objects):
    parser = runpy.run_path(str(base/"RE-001-node115-lock-name/rebuild.py"))
    methods = {}
    for path in sorted(objects.glob("alt_state_decode_bin-*.rcgu.o")):
        raw = path.read_bytes()
        if not raw.startswith(b"\x7fELF"):
            continue
        obj = parser["Object"](raw)
        for fn in obj.syms:
            name,k,sec,off,n = fn
            if k!=2 or not sec or not n:
                continue
            if n!=241 and not (n==5519 and "Hip3StarState" in name):
                continue
            require(not off and obj.section(sec)==obj.symbol_bytes(fn),"whole STT_FUNC")
            links = sorted((p,k,a,(parser["name"](obj,s),*s[1:])) for p,k,a,s in obj.rels(sec))
            require(name not in methods,"duplicate compiler method")
            methods[name] = obj.symbol_bytes(fn),links,obj,sec
    return methods


def generate(base,objects):
    root=base.parents[1]
    sys.path.insert(0,str(root/"tools"))
    from byte_progress import compare
    from elf_index import sections
    from fde_extents import fde_extents
    dex = {}
    for stage,value in [(9,"d93bee6d643c7f0e1be429a6a4d70b016269da217272c136326ba29db3881862"),
                        (11,"312ed0e727601db5f8fcc44b3e81d023c3f4513b7ddafe8cf262975300ea0627")]:
        directory = base/(DEX+str(stage))
        manifest = pinned(directory/"MANIFEST.sha256",value)
        for line in manifest.decode().splitlines():
            h,path = line.split("  ")
            pinned(directory/path,h)
        dex[stage] = (json.loads((directory/"census.json").read_bytes())["windows"],
                      (directory/"bodies.bin").read_bytes())
    old = json.loads(pinned(base/HSE/"census.json",
        "a0f9ec4bf74ba8482d995cf1cd2d9c840e880ed7c52bfc872291e463311321cf"))["records"]
    archive = pinned(base/HSE/"bodies.bin",
        "01766d1b81aa41e9eef0f90ca444834740834f6f6b18c74a5d14c208c6b86ae3")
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



    def prior_body(stage,index,location):
        records,blob = dex[stage]
        r = records[index]
        require(r["start"]==location and r["end"]==frames[location],"prior extent")
        n = r["end"]-location
        b = blob[r["offset"]:r["offset"]+n]
        native = read(".text",location,n)
        require(digest(native)==r["target_body_sha256"] and digest(b)==r["body_sha256"],"prior hashes")
        rel = [dict(offset=f["offset"],width=4,kind=f["type"],addend=f["addend"]) for f in r["relocations"]]
        checked = compare(b,native,rel)
        require(checked["relocation_qualified"] and r["raw_equal_bytes"]==checked["raw_equal_bytes"],
                "prior qualification")
        return r["symbol"],b,rel,checked

    v = 0x22a3a80
    target = read(".text",v,241)
    methods = collect(base,objects)
    candidates = []
    passed = []
    for name,(b,edges,_,_) in methods.items():
        if len(b)!=241:
            continue
        score = compare(b,target,fields(edges))
        candidates.append(dict(symbol=demangle(name),source_sha256=digest(b),comparison=score))
        if score["relocation_qualified"]:
            passed.append(name)
    require(len(candidates)==4,"compiler candidate count")
    key, = passed
    body,links,obj,_ = methods[key]
    rel = fields(links)
    symbol = demangle(key)
    require("deserialize_option::<serde_core::de::impls::OptionVisitor<alt_state_decode::dex::Hip3StarState>>"
            in symbol and all(body[p:p+4]==bytes(4) and a==-4 for p,k,a,s in links),"typed option")
    require([(p,k) for p,k,a,s in links]==[(83,2),(158,4)],"option field roles")
    prev = old[920]
    off = prev["source_offset"]
    before = archive[off:off+241]
    require(prev["id"]=="node115-i3929-hse-22a3a80" and prev["start"]==v and
            prev["end"]==frames[v]==v+241 and prev["relocations"]==rel and
            prev["source_body_sha256"]==digest(before) and
            prev["target_body_sha256"]==digest(target),"HSE1 identity")
    prior = compare(before,target,rel)
    require(prior["raw_equal_bytes"]==232 and prior["non_relocation_difference_offsets"]==[12] and
            body[10:20]==b"\x49\xbe"+struct.pack("<Q",2**63+1) and
            [i for i in range(241) if before[i]!=body[i]]==[12],"previous niche discrepancy")
    domain = sorted(a for a,e in frames.items() if e==a+241)
    scores = [compare(body,read(".text",a,241),rel) for a in domain]
    require(len(domain)==98 and [a for a,c in zip(domain,scores) if c["relocation_qualified"]]
            ==list(CASES),"complete candidate set")
    result = scores[domain.index(v)]
    require(result["raw_equal_bytes"]==result["equal_non_relocation_bytes"]==233 and
            not result["raw_equal"],"unlinked result")

    desc = links[0][3]
    (p,k,a,text), = obj.rels(desc[2])
    message = obj.symbol_bytes(text)
    require((p,k,a)==(0,1,0) and message==b"failed to fill whole buffer" and
            obj.symbol_bytes(desc)==struct.pack("<QQQ",0,27,37),"compiler short read")
    inner = links[1][3][0]
    code,edges,_,_ = methods[inner]
    require("any_inner" in inner and "Hip3StarState" in inner and len(code)==5519,
            "compiler payload reader")
    for index,site in [(149,0x451cae0),(198,0x4d42b50)]:
        prior_symbol,source,local,_ = prior_body(9,index,site)
        require((prior_symbol,source,local)==(symbol,body,rel),"same qualified option symbol")

    def bound(option,site):
        _,descriptor,reader,_,_ = CASES[site]
        def target_of(p):
            return site+p+4+struct.unpack_from("<i",option,p)[0]
        return option[157]==0xe8 and target_of(83)==descriptor and target_of(158)==reader

    branches = []
    for site,(caller,data,callee,stage,index) in CASES.items():
        native = read(".text",site,241)
        require(bound(native,site),"expected operand pair")
        for p in (83,158):
            for peer,(_,d,t,_,_) in CASES.items():
                if peer==site:
                    continue
                changed = bytearray(native)
                struct.pack_into("<i",changed,p,(d if p==83 else t)-site-p-4)
                require(compare(body,changed,rel)["relocation_qualified"] and not bound(changed,site),
                        "crossed descriptor or callee")
        require(address(site,83)==data and read(".data.rel.ro",data,24)==obj.symbol_bytes(desc)
                and read(".rodata",slots[data],27)==message,"short read descriptor")
        require(call(site,158)==callee and call(caller,9371)==site,"direct call chain")
        prior_symbol,source,operands,checked = prior_body(stage,index,callee)
        require(prior_symbol==demangle(inner),"payload symbol")
        if stage==9:
            require(code==source and fields(edges)==operands,"rebuilt payload")
            labels = {4721:b"as",4785:b"mes"}
            keys = {10471:b"ss",10635:b"schema",10720:b"hip3_backstop_liquidator_state",10881:b"df"}
            require(frames[caller]==caller+12322 and read(".text",caller+9375,18).hex()
                    =="488b8424d000000048b90100000000000080","caller option result")
        else:
            require(len(source)==6855 and source!=code,"retain differing inlining")
            labels = {5881:b"as",6018:b"mes"}
            keys = {10725:b"ss",10476:b"schema",10815:b"hip3_backstop_liquidator_state",10894:b"df"}
            caller_symbol,_,caller_fields,_ = prior_body(11,1,caller)
            require("MainOrHip3" in caller_symbol and any(f["offset"]==9371 and f["kind"]==4
                    for f in caller_fields),"other caller")
        for origin,items in [(caller,keys),(callee,labels)]:
            for p,lit in items.items():
                require(read(".rodata",address(origin,p),len(lit))==lit,"record keys")
        branches.append(dict(start=site,caller=caller,caller_size=frames[caller]-caller,
                             caller_sha256=digest(read(".text",caller,frames[caller]-caller)),caller_field=9371,
                             data=data,callee=callee,callee_stage=stage,callee_index=index,inner_symbol=prior_symbol,
                             payload_sha256=digest(source),payload_comparison=checked,
                             option_comparison=scores[domain.index(site)]))

    audit = runpy.run_path(str(base/AUDIT/"audit.py"))
    elf = audit["Image"](image)
    peers = [audit["site"](elf,v,a,rel[1],demangle(inner)) for a in [0x4d42b50,0x451cae0]]
    require([r["result"] for r in peers]==["displacement-only","fde-size-differs"],
            "canonical peer and different-size control")
    skip = {p+i for p,k,a,s in links for i in range(4)}
    for i in range(241):
        if i not in skip:
            bad = bytearray(body)
            bad[i] ^= 1
            require(not compare(bytes(bad),target,rel)["relocation_qualified"],"single-byte corruption")
    for i in range(2):
        require(not compare(body,target,[rel[i]])["relocation_qualified"],"missing operand")
    for a in (v-1,v+1):
        require(not compare(body,read(".text",a,241),rel)["relocation_qualified"],"shifted start")

    row = dict(id=prev["id"],phase=1,previous_index=920,previous_sha256=digest(before),
        previous_comparison=prior,start=v,end=v+241,target_body_sha256=digest(target),
        source_symbol=symbol,source_offset=0,source_body_sha256=digest(body),relocations=rel,comparison=result)
    report = dict(target_sha256=TARGET,source_sha256=digest(body),records=[row],domain=domain,
                  scores=[[c["raw_equal_bytes"],len(c["non_relocation_difference_offsets"])] for c in scores],
                  candidates=candidates,branches=branches,peer_checks=peers)
    print("node #115",TARGET,"4 source candidates, 98 equal-length FDEs, 3 matches")
    print("0x22a3a80 233/241 raw, 233/233 literals, 2 unresolved fields, previous 232")
    print("Three direct caller and payload paths, 1 equivalent peer, 1 different-size control")
    print("Rejected 233 corruptions, 2 missing operands, 2 shifted extents, 12 swapped references")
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
