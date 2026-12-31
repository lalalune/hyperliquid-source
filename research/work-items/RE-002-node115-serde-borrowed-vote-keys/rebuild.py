"""Raw MessagePack borrowed field-key visitors of node #115."""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import runpy
import struct
import sys

HERE = Path(__file__).resolve().parent
TARGET = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
VOTES = "RE-008-alt-vote-trackers"
# Scope the search to the existing next_key callers, one group per compiler symbol.
CASES = {
    "UniqueKeyState": (70, (105,481,920)),
    "VoteTrackerInner": (85, (104,477,916)),
}


def digest(raw):
    return sha256(raw).hexdigest()


def require(ok, what):
    if not ok:
        raise ValueError(what)


def pinned(path, expected):
    raw = path.read_bytes()
    require(digest(raw)==expected, str(path))
    return raw


def compiler(base, objects):
    parser = runpy.run_path(str(base/"RE-001-node115-lock-name/rebuild.py"))
    found = {}
    for path in sorted(objects.glob("alt_state_decode_bin-*.rcgu.o")):
        raw = path.read_bytes()
        if b"FieldVisitor" not in raw:
            continue
        obj = parser["Object"](raw)
        for fn in obj.syms:
            name,kind,sec,off,size = fn
            if not (kind==2 and sec and "serde_core" in name and "rmp_serde" in name):
                continue
            for case in CASES:
                if case not in name:
                    continue
                if "visit_borrowed_bytes" in name and "FieldVisitor" in name:
                    key = case,"visitor"
                elif "next_key" in name and "MapAccess" in name and size in (1952,2003):
                    key = case,"caller"
                else:
                    continue
                body = obj.symbol_bytes(fn)
                require(not off and size == len(body) and body == obj.section(sec), "complete symbol")
                require(key not in found, "duplicate compiler function")
                rels = sorted(obj.rels(sec))
                fields = [dict(offset=p,width=4,kind=k,addend=a) for p,k,a,s in rels]
                symbols = {p:parser["name"](obj,s) for p,k,a,s in rels}
                found[key] = (name,body,fields,symbols)
                print(case,key[1],size,digest(raw),path.name)
    require(len(found)==4, "both callers and both visitors")
    return found


def generate(base, objects):
    root = base.parents[1]
    sys.path.insert(0,str(root/"tools"))
    from byte_progress import compare
    from elf_index import sections
    from fde_extents import fde_extents

    image = pinned(root/"artifacts/node/115/hl-node",TARGET)
    old = base/VOTES
    pinned(old/"harness/Cargo.lock","3451cdb400d6671ee520dfd945a3208c990dd8f5c4160bf6421744025e43f885")
    pinned(old/"harness/l/src/lib.rs","adc8b2ede7bb54a3715499e2dd39e00167709e62f4a9a8fd5b792be2638271c0")
    census = json.loads(pinned(old/"census.json",
                        "f5875c756a17528133635baf8306263caa14475bda37eefdb73c3d692e71990e"))
    archive = pinned(old/"bodies.bin",
                     "38ff5f92abc1e9a38f26a0e0046f9ab6544aeb37d17a295b32e96e0b642c2c97")
    found = compiler(base,objects)
    frames = {f["start"]:f["end"] for f in fde_extents(image)[1] if f["section"]==".text"}
    text, = [s for s in sections(image) if s["name"]==".text"]
    delta = text["offset"]-text["address"]

    def read(v,n):
        require(text["address"]<=v<=text["address"]+text["size"]-n, ".text extent")
        return image[v+delta:v+delta+n]

    code = bytearray()
    rows = []
    for case,(n,indices) in CASES.items():
        name,raw,fields,_ = found[case,"visitor"]
        require(not fields and n==len(raw), "complete field-free code")
        symbol,src,rel,names = found[case,"caller"]
        require(names[804]==name and src[803:808]==b"\xe8\0\0\0\0", "compiler call")
        require(dict(offset=804,width=4,kind=4,addend=-4) in rel, "ELF PLT32")
        offset = len(code)
        code += raw
        hits = []
        for i in indices:
            r = census["windows"][i]
            v = r["start"]
            require(frames[v] == r["end"] == v+len(src) and case in r["symbol"] and
                    "next_key" in r["symbol"], "caller")
            p = r["offset"]
            require(src == archive[p:p+len(src)] and digest(src)==r["body_sha256"], "archived caller")
            prior = [(f["offset"],f["type"],f["addend"]) for f in r["relocations"]]
            require([(f["offset"],f["kind"]) for f in rel]==[(a,b) for a,b,_ in prior], "operand sites")
            caller = read(v,len(src))
            cmp = compare(src,caller,rel)
            require(cmp["relocation_qualified"] and cmp["raw_equal_bytes"]==r["raw_equal_bytes"] and
                    digest(caller)==r["target_body_sha256"], "qualified caller")
            # Decode the caller before comparing candidate bodies. No callee
            # relocation or target address is introduced into the source.
            dest = v+808+struct.unpack_from("<i",caller,804)[0]
            require(caller[803]==0xe8 and frames[dest]==dest+n, "native direct call")
            bad = bytearray(caller)
            bad[804] ^= 1
            require(v+808+struct.unpack_from("<i",bad,804)[0]!=dest, "changed destination")
            target = read(dest,n)
            check = compare(raw,target,[])
            require(check["raw_equal"] and target == raw and check["relocation_bytes"]==0, "raw exact")
            for j in range(n):
                bad = bytearray(raw)
                bad[j] ^= 1
                require(not compare(bad,target,[])["raw_equal"], "literal control")
            for shift in (-1,1):
                require(read(dest+shift,n)!=raw, "shifted start")
            require(dest not in hits, "distinct callers")
            hits.append(dest)
            rows.append(dict(case=case,start=dest,end=dest+n,source_symbol=name,source_offset=offset,
                             source_body_sha256=digest(raw),target_body_sha256=digest(target),
                             comparison=check,relocations=[],
                             caller=dict(index=i,start=v,end=v+len(src),offset=804,symbol=symbol,
                                         source_sha256=digest(src),target_sha256=digest(caller),
                                         literal=cmp["equal_non_relocation_bytes"],
                                         raw_equal_bytes=cmp["raw_equal_bytes"])))
        exact = sorted(v for v,u in frames.items() if u-v==n and read(v,n)==raw)
        require(exact==sorted(hits), "all complete raw copies reached from paired callers")
        print(case,n,"raw, zero fields",list(map(hex,hits)))
    rows.sort(key=lambda r:r["start"])
    require(len(rows)==6 and sum(r["end"]-r["start"] for r in rows)==465, "total")
    print("node #115",TARGET)
    print("6 exact FDEs, 465 raw bytes, 0 fields, 465 one-bit controls, 12 shifts and 6 call controls")
    report = dict(target_sha256=TARGET,source_sha256=digest(code),records=rows)
    return {"bodies.bin":bytes(code),"comparison.json":(json.dumps(report,separators=(",",":"), sort_keys=True)+"\n").encode()}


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
