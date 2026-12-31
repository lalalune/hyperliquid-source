"""Rebuild and check the typed JSON order, deployment, token, position and context vectors on node #115."""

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
WAVE = "RE-002-node115-rmp-serde-json-monomorph-census"
HSE = "RE-002-i3929-harness-same-extent-wave2"
WRITER = "&mut alloc::vec::Vec<u8>"
COMPACT = f"{WRITER}, serde_json::ser::CompactFormatter"
COMPOUND = f"<serde_json::ser::Compound<{COMPACT}> as serde_core::ser::"
MAP = COMPOUND + "SerializeMap>::serialize_entry::<str, "
FIELD = COMPOUND + "SerializeStruct>::serialize_field::<"
SER = f" as serde_core::ser::Serialize>::serialize::<&mut serde_json::ser::Serializer<{WRITER}>>"
ORDERS, STATES, TOKENS, POSITIONS, CTXS = 0x2ebdc50, 0x2ec1280, 0x2ec4b50, 0x2ec8ab0, 0x2eca1c0
ESCAPE, RESERVE, EXTEND, DIGITS = 0x2ecabd0, 0x2ef3770, 0x2ee9e50, 0x2ee1ee0
ENTRIES = {
    ORDERS: (475, "FrontendOpenOrder", 0x2f15790),
    STATES: (476, "TokenDetailsApi", 0x2f05f60),
    TOKENS: (478, "legacy::m1::SpotToken", 0x2f18c00),
    POSITIONS: (480, "FAssetPosition", 0x2ee20a0),
    CTXS: (481, "PerpAssetCtxApi", 0x2ed7ce0),
}
WRITERS = {
    0x2f13180: "web::m1::WebData2",
    0x2f05e40: "DeployStatesAuction",
    0x2f190f0: "SpotMeta",
    0x2f13fb0: "ClearinghouseStateApi",
    0x2f06b30: "ApiPosition",
    0x2f05cc0: "GasAuction",
    0x2f18fa0: "SpotPair",
    **{addr: name for _,name,addr in ENTRIES.values()},
}
ROLES = {
    **{v: MAP + "alloc::vec::Vec<typed::" + name + ">>" for v,(_,name,_) in ENTRIES.items()},
    **{v: "<typed::" + name + SER for v,name in WRITERS.items()},
    0x2f15e40: FIELD + "alloc::vec::Vec<typed::FAssetPosition>>",
    0x2f15fc0: FIELD + "alloc::vec::Vec<typed::PerpAssetCtxApi>>",
    0x2ebcec0: MAP + "core::option::Option<typed::GasAuction>>",
    0x2ec9e60: MAP + "typed::ApiPosition>",
    0x2ec8ec0: MAP + "alloc::vec::Vec<typed::SpotPair>>",
    DIGITS: f"<&mut serde_json::ser::Serializer<{WRITER}> as serde_core::ser::Serializer>::serialize_u64",
    ESCAPE: f"serde_json::ser::format_escaped_str_contents::<{COMPACT}>",
    RESERVE: "<alloc::raw_vec::RawVecInner<_>>::reserve::do_reserve_and_handle::<alloc::alloc::Global>",
    EXTEND: "<alloc::vec::Vec<u8>>::extend_from_slice",
}
CONTROL = "<typed::legacy::m1::AssetPosition" + SER
EDGES = {
    0x2f13180: {238: ORDERS, 376: 0x2f15fc0},
    0x2f15790: {476: ORDERS},
    0x2f190f0: {76: 0x2ec8ec0, 117: TOKENS},
    0x2f05e40: {77: STATES, 114: 0x2ebcec0},
    0x2f13fb0: {237: 0x2f15e40},
    0x2ee20a0: {117: 0x2ec9e60},
    0x2f15e40: {21: POSITIONS},
    0x2f15fc0: {21: CTXS},
    0x2ebcec0: {222: 0x2f05cc0},
    0x2ec9e60: {187: 0x2f06b30},
    0x2ec8ec0: {221: 0x2f18fa0, 295: 0x2f18fa0},
}
for start, (_,_,addr) in ENTRIES.items():
    displacement = 6 if start==CTXS else 0
    EDGES[start] = {103: ESCAPE, 221: addr, 295: addr,
                    **{p-displacement: RESERVE for p in (340,449,488,521,554,599,641)}}
TAILS = {0x2f15e40,0x2f15fc0,0x2ec9e60}
KEYS = {
    0x2f13180: {225:b"openOrders"},
    0x2f15790: {461:b"children"},
    0x2f190f0: {58:b"universe",99:b"tokens"},
    0x2f05e40: {62:b"states",96:b"gasAuction"},
    0x2f15e40: {11:b"assetPositions"},
    0x2f15fc0: {11:b"assetCtxs"},
    0x2ee20a0: {58:b"type",99:b"position"},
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


def collect(base, objects):
    parser = runpy.run_path(str(base / "RE-001-node115-lock-name/rebuild.py"))
    options = {}
    for path in sorted(objects.glob("field.*.rcgu.o")):
        obj = parser["Object"](path.read_bytes())
        for fn in obj.syms:
            name,kind,sec,offset,size = fn
            if not sec or not size or kind != 2:
                continue
            role = demangle(name)
            if role not in ROLES.values() and role != CONTROL:
                continue
            body = obj.symbol_bytes(fn)
            require(not offset and body == obj.section(sec), "whole compiler section")
            links, data, nested = [], {}, {}
            for p,k,a,t in sorted(obj.rels(sec)):
                require(a == -4 and body[p:p+4] == bytes(4), "unchanged RELA " + role)
                links.append((p,k,a,parser["name"](obj,t)))
                if k == 2 and t[2]:
                    data[p] = obj.symbol_bytes(t) if t[1] == 1 else obj.section(t[2])
                    if p==65 and size==284 and "AssetPosition" in name:
                        nested[p] = [(i-t[3],k0,a0,obj.symbol_bytes(word) if word[1]==1 else obj.section(word[2]))
                                     for i,k0,a0,word in sorted(obj.rels(t[2]))
                                     if t[3]<=i<t[3]+len(data[p])]
            unit = dict(mangled=name, object=path.name, section=sec)
            options.setdefault(role,[]).append((body,links,data,unit,nested))
    return options


def methods(base, objects):
    options = collect(base,objects)
    result = {}
    for v,role in [*ROLES.items(),(None,CONTROL)]:
        candidates=options.get(role,[])
        require(len(candidates)==1, f"{role} expected one compiler definition, got {len(candidates)}")
        result[v]=candidates[0]
    return result


def generate(base, objects):
    root = base.parents[1]
    sys.path.insert(0, str(root / "tools"))
    from byte_progress import compare
    from elf_index import sections
    from fde_extents import fde_extents
    old = json.loads(pinned(base/HSE/"census.json",
        "41c6b3bb0ec561d5d4c9395350420bf18436a03c4da2e3fe5e96cbeee33c64c2"))
    prior = pinned(base/HSE/"bodies.bin", "b7016cd659bbbb8b289cef467e3db9b6a5942a1a4f49049626ec9adb711eb0f0")
    require(old["target_sha256"]==TARGET, "archive target")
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

    s = parts[".rela.dyn"]
    relas = struct.iter_unpack("<QQq",read(".rela.dyn",s["address"],s["size"]))
    slots = {p:a for p,k,a in relas if k == 8}

    def target(v):
        return read(".text", v, frames[v] - v)

    actual = methods(base,objects/"decimal/objects")
    def detail(v,method):
        code,links,_,unit,_=method
        expected = target(v)
        score = compare(code,expected,fields(links)) if len(code)==len(expected) else None
        return dict(start=v,compiler=unit,symbol=demangle(unit["mangled"]),
                    source_sha256=digest(code),target_sha256=digest(expected),
                    bytes=len(code),native_bytes=len(expected),comparison=score,relocations=fields(links))

    for v in ROLES:
        record = detail(v,actual[v])
        require(record["comparison"] and record["comparison"]["relocation_qualified"],
                f"literal mismatch {v:#x}")
    helpers = [detail(v,actual[v]) for v in ROLES if v not in ENTRIES]
    checked, literals, operands = [], [], []
    for v in [*ENTRIES,*WRITERS,0x2f15e40,0x2f15fc0,0x2ebcec0,0x2ec9e60,0x2ec8ec0]:
        code, links, data, unit, nested = actual[v]
        refs = {p:(k,s) for p,k,a,s in links}
        for p,w in EDGES.get(v,{}).items():
            opcode = 0xe9 if v in TAILS else 0xe8
            require(refs[p]==(4,actual[w][3]["mangled"]) and address(v,p)==w and
                    target(v)[p-1]==code[p-1]==opcode, f"typed edge {v:#x}+{p}")
            checked.append([v,p,w])
        for p,key in KEYS.get(v,{}).items():
            require(data[p]==key, f"caller key {v:#x}+{p}")
        for p,k,a,symbol in links:
            va = address(v,p)
            observed = [v,p,k,va,demangle(symbol) if symbol else ""]
            operands.append(observed)
            if k==4:
                require(va in frames, "call destination")
                if v in ENTRIES:
                    require(p in EDGES[v], "unaccounted entry callee")
            elif k==9:
                require(va in slots, "unresolved native GOT")
                observed.append(slots[va])
                if v in WRITERS or v in (0x2f15e40,0x2f15fc0):
                    require("serde_json::error::Error::syntax" in demangle(symbol) and
                            slots[va]==0x5c54800, "syntax GOT")
                else:
                    require(demangle(symbol)=="core::panicking::panic" and
                            slots[va]==0x1680e60, "panic GOT")
            else:
                require(k==2, "unexpected field")
                blob = data[p]
                if v==0x2ee20a0 and p==65:
                    require(va==0x64612a0 and blob==read(".data.rel.ro",va,40) and
                            blob==struct.pack("<QQQQQ",0,14,0,6,0),"enum descriptor")
                    require(nested[p]==[(0,1,0,b"FAssetPosition"),(16,1,0,b"oneWay")], "enum names")
                    for off,_,_,word in nested[p]:
                        require(read(".rodata",slots[va+off],len(word))==word, "native enum")
                        literals.append([v,p,slots[va+off],word.decode()])
                elif va>=parts[".data.rel.ro"]["address"]:
                    require(len(blob)==24 and blob[16:]==read(".data.rel.ro",va+16,8)==
                            struct.pack("<II",641,42), "panic site")
                    length=struct.unpack("<Q",read(".data.rel.ro",va+8,8))[0]
                    require(read(".rodata",slots[va],length).endswith(b"/serde_json/src/ser.rs"),
                            "panic path")
                else:
                    require(blob and read(".rodata",va,len(blob))==blob, f"literal {v:#x}+{p} {blob}")
                    literals.append([v,p,va,blob.decode()])
        if v in ENTRIES:
            p=392 if v==CTXS else 398
            require(data[p]==b"internal error: entered unreachable code" and
                    set(refs)==set(EDGES[v])|{p,p+7,p+18}, "all vector references")
    print(f"{len(checked)} compiler and target edges, {len(literals)} keys/literals. {len(operands)} native fields.")

    # The old auxiliary projection has the same machine code but names a
    # different enum. The two metadata objects are separate compiler outputs.
    other=actual[None]
    require(other[0]==actual[0x2ee20a0][0] and
            other[2][65]==struct.pack("<QQQQQ",0,13,0,6,0) and
            other[4][65]==[(0,1,0,b"AssetPosition"),(16,1,0,b"oneWay")], "old enum negative")
    print("Identical 284-byte variant code. Descriptor requires FAssetPosition, rejecting AssetPosition.")

    history=[]
    for family,filename,docsha,blobsha,addresses in (
        ("RE-001-node115-first-party-serialize-wave2-census","records.json",
         "bb5ea8db3b482e744f180953b2735c4dbcd4c84c013da616dd7017589dc5d4ba",
         "29a523a4a90e52017dd97030c1899fdbf4ea03b223c78c0a0292e4a4ef92d0a4", [0x2f05e40,0x2f190f0]),
        ("RE-001-node115-first-party-serialize-wave3-census","records.json",
         "524d64154ba4434dc5e8b629567877dafab8648e2f31a60796f3808e1dc91313",
         "67dc925d7be354b772adc358da11a5c496c9828c426ed491d160f2f0f9e18a4a", [0x2f05cc0,0x2f18fa0]),
        ("RE-001-node115-first-party-serialize-wave4-census","records.json",
         "d197d639ee6dd657894a3ced42d1505ed88320718dbdb0ca4875936f3b67081f",
         "9d52cae8126474b781072d4173cf35c0300b43e006d8d07d41b7282a15051589",
         [0x2ed7ce0,0x2f05f60,0x2f06b30,0x2f13fb0,0x2f15790]),
        ("RE-011-i3921-info-api-json-serializers-wave2-115","comparison.json",
         "20c6d04b4d968c7a486879e287106189672594d047e36eed1aebee70116eaa91",
         "028e5e77a13197ec5263725827e6c7810c0bbaf2a11e407d713b8d75fde7ad3a", [0x2ee20a0,0x2f18c00]),
        ("RE-011-i3921-info-api-web-data2-wave3-115","comparison.json",
         "ce00ccf82a9be1cf1e7652b68a52240eea2f4f22125feb12b142c170daea01b7",
         "e300b3297920fa72d48f03f431bc0c9a6fa58c0bdb18c70ba4d83c82d5220ee0", [0x2f13180]),
    ):
        document=json.loads(pinned(base/family/filename,docsha))
        raw=pinned(base/family/"bodies.bin",blobsha)
        for v in addresses:
            row,=[x for x in document["records"] if x["start"]==v]
            off=row["source_offset"]
            src=raw[off:off+row["size"]]
            body,links,_,_,_=actual[v]
            require(row["end"]==frames[v] and digest(src)==row["source_body_sha256"],"historical interval")
            if filename=="records.json":
                require(body==src and fields(links)==row["relocations"] and
                        digest(target(v))==row["target_body_sha256"],"historical serializer")
            else:
                # These historical bodies have previously placed fields.
                # Compare their untouched literals separately, never use their operands.
                require(compare(body,src,fields(links))["relocation_qualified"] and
                        all(field in fields(links) for field in row["relocations"]), "historical partial")
            score=compare(src,target(v),row["relocations"])
            require(score["relocation_qualified"], "prior verification")
            history.append(dict(start=v,packet=family,source_sha256=digest(src),comparison=score))
    require({x["start"] for x in history}==set(WRITERS),"writer references")
    print("Replayed twelve archived serializers. Nine intact compiler bodies and three partials.")

    # Reject use of the otherwise identical entry under the other row type.
    first,second=actual[ORDERS],actual[TOKENS]
    require(first[0]==second[0] and first[3]["mangled"]!=second[3]["mangled"] and
            first[3]["object"]==second[3]["object"] and first[3]["section"]!=second[3]["section"],
            "distinct specializations")
    for key in (ORDERS,TOKENS):
        cross=TOKENS if key==ORDERS else ORDERS
        for p in (221,295):
            candidate,=[s for q,k,a,s in actual[cross][1] if p==q]
            require(candidate!=actual[ENTRIES[key][2]][3]["mangled"],"crossed symbol control")
    print("Rejected both order/token substitutions by independent incoming and writer symbols.")

    def alternatives(variant):
        candidates=collect(base,objects/variant/"objects")
        return {v:candidates.get(role,[])for v,role in ROLES.items()}

    wrong=alternatives("wrong")
    negatives=[]
    for v,p,expected in [(0x2f13180,225,b"openOrderx"),(0x2f190f0,99,b"tokenx")]:
        item,=wrong[v]
        require(item[0]==actual[v][0] and item[2][p]==expected and
                expected!=actual[v][2][p], "same body wrong name")
        negatives.append([v,p,expected.decode(),detail(v,item)])
    for v in (ORDERS,TOKENS):
        require(wrong[v][0][0]==actual[v][0], "same entries after key change")

    newer=alternatives("current")
    for v in ENTRIES:
        require(len(newer[v])==1 and newer[v][0][0]==actual[v][0], "itoa 1.0.19 entry")
    require(not newer[DIGITS], "1.0.19 helper observation")
    split=alternatives("split")
    mixed=[]
    for v in ENTRIES:
        sizes=sorted(len(item[0]) for item in split[v])
        require(sizes==([514,648] if v==CTXS else [536,654]), "cross-unit alternatives")
        for item in split[v]:
            matches=[]
            for p,k,a,s in item[1]:
                if p in (221,295,175,263) and k==4:
                    matches.append([p,s])
            mixed.append(dict(candidate=detail(v,item),calls=matches))
    # In the split probe the 654-byte order candidate actually calls the
    # wrong-sized 819-byte writer. Its 842-byte sibling is never used here.
    order,=[item for item in split[ORDERS] if len(item[0])==654]
    row,=[item for item in split[0x2f15790] if len(item[0])==819]
    require(order[0]==actual[ORDERS][0] and
            [s for p,k,a,s in order[1] if p in (221,295)]==[row[3]["mangled"]]*2 and
            {len(item[0]) for item in split[0x2f15790]}=={819,842}, "wrong-size callee")
    print("Rejected openOrderx, tokenx and the duplicate-symbol build with 819/842 writer.")
    print("itoa 1.0.19 also reproduces all five entries. No standalone serialize_u64 there.")
    archive = b""
    entries = []
    vector_peers = [ORDERS,TOKENS,0x5083480,0x509a850]
    peer_rows = {0x5083480:0x5196bc0,0x509a850:0x51ccb60,0x50749d0:0x4d537e0}
    for v,(ix,_,writer) in ENTRIES.items():
        n = 648 if v==CTXS else 654
        initial = 602 if v==CTXS else 590 if v==POSITIONS else 587
        scores_expected=(initial,609 if v==CTXS else 613,n-52)
        row = old["records"][ix]
        uid = f"node115-i3929-hse2-{v:x}"
        body, links, data, unit, _ = actual[v]
        rel = fields(links)
        require(len(body)==n and len(rel)==13 and frames[v]==v+n==row["end"] and row["start"]==v
                and row["id"]==uid and row["target_body_sha256"]==digest(target(v)) and
                row["relocations"]==rel and row["dependency"]=="vendored-crates", "owner")
        index = row["source_offset"]
        prev = prior[index:index+n]
        before = compare(prev,target(v),rel)
        require(digest(prev)==row["source_body_sha256"] and not before["relocation_qualified"]
                and row["raw_equal_bytes"]==before["raw_equal_bytes"] and
                row["equal_non_relocation_bytes"]==before["equal_non_relocation_bytes"], "historical failure")
        domain = sorted(a for a in frames if frames[a]==a+n)
        scores = {a:compare(body,target(a),rel) for a in domain}
        matches = [a for a in domain if scores[a]["relocation_qualified"]]
        comp = scores[v]
        print(f"{v:#x} {len(domain)} complete same-size FDEs, matches: {[hex(x) for x in matches]}")
        same = vector_peers if v in (ORDERS,TOKENS) else [v,0x50749d0] if v==POSITIONS else [v]
        peers=[]
        for t in matches:
            dst = ENTRIES[t][2] if t in ENTRIES else peer_rows[t]
            require(dst in frames and
                    address(t,221)==address(t,295)==dst and
                    address(t,103)==(ESCAPE if t in ENTRIES else 0x50a3510) and
                    address(t,340 if n==654 else 334)==(RESERVE if t in ENTRIES else 0x5963a10),
                    "peer callees")
            peers.append(dict(start=t,row=dst,role_matches=dst==writer,
                              destinations=[address(t,p) for p,k,a,s in links]))
        require([p["start"] for p in peers if p["role_matches"]]==[v], "writer discrimination")
        require(matches==same and (before["raw_equal_bytes"], comp["raw_equal_bytes"],
                comp["equal_non_relocation_bytes"])==scores_expected, "same-size domain")
        old_score = before["raw_equal_bytes"]
        raw_score = comp["raw_equal_bytes"]
        print(f"Raw {old_score} to {raw_score}/{n}, all {n-52} literals agree, {len(rel)} unresolved RELA.")
        entries.append(dict(id=uid,start=v,end=frames[v],symbol=ROLES[v],compiler=unit,
                            source_offset=len(archive),source_body_sha256=digest(body),
                            target_body_sha256=digest(target(v)),relocations=rel,comparison=comp,
                            previous_index=ix,previous_sha256=digest(prev),previous_comparison=before,
                            domain=domain,peers=peers,scores=[[s["raw_equal_bytes"],len(s["non_relocation_difference_offsets"])]
                                                  for s in scores.values()]))
        archive += body
        occupied = {f["offset"]+j for f in rel for j in range(4)}
        for p in set(range(n))-occupied:
            bad = bytearray(body)
            bad[p] ^= 1
            require(not compare(bytes(bad),target(v),rel)["relocation_qualified"], "literal flip")
        for i, field in enumerate(rel):
            require(not compare(body,target(v),rel[:i]+rel[i+1:])["relocation_qualified"], "removed RELA")
            p = field["offset"]
            bad = bytearray(target(v))
            bad[p] ^= 1
            require(compare(body,bytes(bad),rel)["relocation_qualified"] and
                    v+p+4+struct.unpack_from("<i",bad,p)[0]!=address(v,p), "changed destination")
        for shift in (-1,1):
            require(not compare(body,read(".text",v+shift,n),rel)["relocation_qualified"], "wrong start")
    print("Rejected 3004 literal flips, 65 withdrawn relocations and ten shifted starts.")
    print("Detected 65 altered destinations that pass literal-only comparison.")
    report = dict(target_sha256=TARGET,source_sha256=digest(archive),records=entries,
                  support=helpers,edges=checked,literals=literals,operands=operands,history=history,
                  descriptor_control=detail(0x2ee20a0,other),wrong_keys=negatives,
                  split=mixed,split_writers=[detail(0x2f15790,x) for x in split[0x2f15790]],
                  itoa19=[detail(v,newer[v][0]) for v in ENTRIES])
    return {"comparison.json":(json.dumps(report,separators=(",",":"), sort_keys=True)+"\n").encode(),"bodies.bin":archive}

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

