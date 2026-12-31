"""Cross-check the old #115 global vote symbol names with both code and descriptors."""
import argparse
from collections import defaultdict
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
VOTES = "RE-008-alt-global-votes"
METHOD = {"tuple variant":"tuple_variant","struct variant":"struct_variant",
          "newtype variant":"newtype_variant_seed"}
CALLS = {
    433:(0x4892b50,0x5352b70,5016,9),
    436:(0x4892d40,0x5352b70,5016,25),
    437:(0x4892dc0,0x534d7c0,831,6),
    438:(0x4893030,0x478bf10,779,1),
    440:(0x48931b0,0x478aa10,527,1),
    442:(0x4893590,0x5352b70,5016,1),
    443:(0x4893910,0x5352b70,5016,1),
    445:(0x4893c10,0x478ede0,607,1),
    446:(0x4893d10,0x478bf10,779,1),
}
LABELS = ("VoteGlobalAction","SetBole","SetGossipPriority","GossipPriorityGasAuctionChange")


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


def collect(base, objects):
    parser = runpy.run_path(str(base/"RE-001-node115-lock-name/rebuild.py"))
    chosen = {}
    refs = defaultdict(list)
    data = {}
    for path in sorted(objects.glob("alt_state_decode_bin-*.rcgu.o")):
        raw = path.read_bytes()
        if not raw.startswith(b"\x7fELF"):
            continue
        obj = parser["Object"](raw)
        for fn in obj.syms:
            name, typ, sec, off, n = fn
            if not sec or not n:
                continue
            if typ == 1 and name.startswith("anon.") and n <= 120:
                data[name] = obj.symbol_bytes(fn),[(p-off,k,a,s[0]) for p,k,a,s in obj.rels(sec)
                                                  if off <= p < off+n]
            if typ != 2 or off:
                continue
            if n == 118 and "UnitVariantAccess" in name and any(t in name for t in LABELS):
                rels = sorted(obj.rels(sec))
                body = obj.symbol_bytes(fn)
                require(name not in chosen and body == obj.section(sec) and
                        all(body[p:p+4]==bytes(4) for p,k,a,s in rels), "whole compiler method")
                chosen[name] = body,rels
            if n >= 250 and "rmp_serde" in name:
                rels = sorted(obj.rels(sec))
                for p,k,a,s in rels:
                    if "UnitVariantAccess" in s[0]:
                        refs[s[0]].append((p,obj.symbol_bytes(fn),rels,name))
    grouped = defaultdict(list)
    for name,(body,fields) in chosen.items():
        record = {p:s[0] for p,k,a,s in fields}
        desc,links = data[record[16]]
        (p,k,a,text), = links
        literal = data[text][0]
        require((p,k,a)==(0,1,0) and desc==struct.pack("<QQ",0,len(literal)), "compiler descriptor")
        symbol = demangle(name)
        method = METHOD[literal.decode()]
        require("::"+method+"::" in symbol and "alt_state_decode::votes::" in symbol,
                "compiler symbol and literal")
        for p,caller,links,caller_name in refs[name]:
            require(caller[p-1:p+4]==b"\xe8\0\0\0\0" and
                    any((q,k,a,s[0])==(p,4,-4,name) for q,k,a,s in links), "symbolic call")
            grouped[body,literal,symbol].append((p,caller,links,caller_name,fields))
    require(len(grouped)==9 and len(chosen)==46 and sum(map(len,grouped.values()))==46,
            "symbol and caller totals")
    return grouped


def fields(links):
    return [dict(offset=p,width=4,kind=k,addend=a) for p,k,a,s in links]


def generate(base,objects):
    root=base.parents[1]
    sys.path.insert(0,str(root/"tools"))
    from byte_progress import compare
    from elf_index import sections
    from fde_extents import fde_extents
    manifest = pinned(base/VOTES/"MANIFEST.sha256",
                      "2d37d6d6a76151ff065a75b1ce1e55a812c1c15f02d766d090defe1384991b71")
    for line in manifest.decode().splitlines():
        h,path = line.split("  ")
        pinned(base/VOTES/path,h)
    doc = json.loads((base/VOTES/"census.json").read_bytes())
    source = (base/VOTES/"bodies.bin").read_bytes()
    grouped = collect(base,objects)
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
    rows = []
    callers = {}
    for index,(v,c,n,count) in CALLS.items():
        old = doc["windows"][index]
        require(v==old["start"] and v+118==old["end"]==frames[v] and frames[c]==c+n,
                "complete method and caller FDEs")
        target = read(".text",v,118)
        require(digest(target)==old["target_body_sha256"], "method identity")
        compiled = source[old["offset"]:old["offset"]+118]
        require(digest(compiled)==old["body_sha256"], "archived body")
        table = address(v,16)
        desc = read(".data.rel.ro",table,16)
        text = read(".rodata",slots[table],struct.unpack_from("<Q",desc,8)[0])
        require(desc==struct.pack("<QQ",0,len(text)) and text.decode() in METHOD, "native descriptor")
        same = [(m,names) for m,names in grouped.items() if m[0]==compiled]
        wrong = [m[2] for m,names in same if m[1]!=text]
        (key,hits), = [(m,names) for m,names in same if m[1]==text]
        body,label,symbol = key
        require(len(hits)==count and len(wrong)>0, "complete alias set")
        caller = read(".text",c,n)
        links = []
        for p,obj,rels,name,method_rels in sorted(hits,key=lambda x:x[0]):
            method_fields = fields(method_rels)
            require([x["offset"] for x in method_fields]==[16,28,50,72,88,98] and
                    compare(body,target,method_fields)["relocation_qualified"], "raw method comparison")
            if index == 445:
                require("VotePayloadProbe" in name and len(obj)!=n, "probe-only caller")
                require(call(c,498)==v and call(c,110)==0x535af40 and frames[0x535af40]==0x535af40+351 and
                        address(0x535af40,162)==0x454da0 and read(".rodata",0x454da0,16)==b"VoteGlobalAction" and
                        call(0x535af40,193)==0x478ea40, "native VoteGlobalAction payload reader")
                links.append(498)
                result = None
            else:
                result = compare(obj,caller,fields(rels))
                require(result["relocation_qualified"] and call(c,p)==v, "matched caller and method site")
                links.append(p)
            record = dict(start=c,end=c+n,sha256=digest(caller),compiler_sha256=digest(obj),
                          compiler_extent=len(obj),comparison=result)
            require(callers.setdefault(c,record)==record, "caller consistency")
        changed = symbol!=old["symbol"]
        require((old["symbol"] in wrong)==changed, "archived alternate")
        score = compare(body,target,method_fields)
        require(score["raw_equal_bytes"]==old["raw_equal_bytes"] and len(set(links))==count, "old totals")
        rows.append(dict(start=v,end=v+118,index=index,source_sha256=digest(compiled),
                         target_sha256=digest(target),comparison=score,archived_symbol=old["symbol"],
                         compiler_symbol=symbol,descriptor=table,literal=label.decode(),address=slots[table],
                         caller=c,call_offsets=links,changed=changed,other_symbols=sorted(wrong)))
        print(hex(v),label.decode(),count,"sites", "corrected" if changed else "control")
    require([r["index"] for r in rows if r["changed"]]==[436,442,443,445,446], "changed set")
    result = dict(target_sha256=TARGET,records=rows,callers=callers)
    print("node #115",TARGET,"5 symbol corrections, 4 controls, zero byte changes")
    return {"comparison.json":(json.dumps(result,separators=(",",":"), sort_keys=True)+"\n").encode()}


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
