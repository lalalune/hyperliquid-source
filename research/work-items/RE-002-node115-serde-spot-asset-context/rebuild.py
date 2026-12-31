"""Rebuild and check the typed JSON spot-asset context writer on node #115."""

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
START, CALLER, INDEX = 0x2ebb420, 0x2f16040, 474
SIBLING = 0x5099cd0
SIB = "RE-002-node115-partial-sibling-bodies-02"
STAKE = "RE-008-node115-staking-record-writers"
RECORDS = "RE-001-node115-first-party-serialize-wave4-census"
WRITER = "&mut alloc::vec::Vec<u8>"
COMPACT = f"{WRITER}, serde_json::ser::CompactFormatter"
COMPOUND = f"<serde_json::ser::Compound<{COMPACT}> as serde_core::ser::"
MAP = COMPOUND + "SerializeMap>::serialize_entry::<str, "
FIELD = COMPOUND + "SerializeStruct>::serialize_field::<"
VEC = "alloc::vec::Vec<typed::SpotAssetCtxApi>"
RECORD = 0x2ed7f30
ESCAPE = 0x2ecabd0
RESERVE = 0x2ef3770
SER = f" as serde_core::ser::Serialize>::serialize::<&mut serde_json::ser::Serializer<{WRITER}>>"
ROLES = {
    START: MAP + VEC + ">",
    CALLER: FIELD + VEC + ">",
    RECORD: "<typed::SpotAssetCtxApi" + SER,
    ESCAPE: f"serde_json::ser::format_escaped_str_contents::<{COMPACT}>",
    RESERVE: "<alloc::raw_vec::RawVecInner<_>>::reserve::do_reserve_and_handle::<alloc::alloc::Global>",
    0x2ebfd30: MAP + "typed::Amount>",
    0x2ec4170: MAP + "core::option::Option<typed::Amount>>",
    0x2edf980: "<typed::Amount" + SER,
    0x2ed8fc0: FIELD + "typed::Coin>",
    0x2ec25a0: MAP + "typed::Coin>",
    0x2ee9e50: "<alloc::vec::Vec<u8>>::extend_from_slice",
    0x44a61d0: "typed::decimal",
}
EDGES = {
    START: {103: ESCAPE, 221: RECORD, 295: RECORD,
            **{p: RESERVE for p in (334, 443, 482, 515, 548, 593, 635)}},
    CALLER: {21: START},
    RECORD: {77: 0x2ebfd30, 123: 0x2ebfd30, 169: 0x2ebfd30, 214: 0x2ec4170, 260: 0x2ebfd30,
             283: 0x2ed8fc0, 325: 0x2ebfd30, 366: 0x2ebfd30, 412: 0x2ee9e50, 480: RESERVE},
    0x2ed8fc0: {21: 0x2ec25a0},
    0x2ebfd30: {103: ESCAPE, 187: 0x2edf980},
    0x2ec4170: {103: ESCAPE, 182: 0x2edf980},
    0x2ec25a0: {103: ESCAPE, 209: ESCAPE},
    0x2edf980: {74: ESCAPE, 155: RESERVE, 185: RESERVE},
    0x2ee9e50: {93: RESERVE},
}
KEYS = {
    CALLER: {11: b"spotAssetCtxs"}, 0x2ed8fc0: {11: b"coin"},
    RECORD: {62: b"prevDayPx", 108: b"dayNtlVlm", 154: b"markPx", 196: b"midPx",
             245: b"circulatingSupply", 310: b"totalSupply", 348: b"dayBaseVlm", 402: b"}"},
    START: {392: b"internal error: entered unreachable code"},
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


def compiler(base, objects):
    parser = runpy.run_path(str(base / "RE-001-node115-lock-name/rebuild.py"))
    methods = {}
    for path in sorted(objects.glob("field.*.rcgu.o")):
        raw = path.read_bytes()
        obj = parser["Object"](raw)
        for fn in obj.syms:
            name, kind, sec, offset, size = fn
            if not sec or not size or kind != 2:
                continue
            role = demangle(name)
            if role not in ROLES.values():
                continue
            body = obj.symbol_bytes(fn)
            require(not offset and body == obj.section(sec), "whole compiler section")
            links, data = [], {}
            for p,k,a,t in sorted(obj.rels(sec)):
                require(a == -4 and body[p:p+4] == bytes(4), "unchanged RELA")
                links.append((p,k,a,parser["name"](obj,t)))
                if k == 2 and t[2]:
                    data[p] = obj.symbol_bytes(t) if t[1] == 1 else obj.section(t[2])
            unit = dict(mangled=name, object=path.name, section=sec)
            require(role not in methods, "unique method")
            methods[role] = (body, links, data, unit)
    return methods


def generate(base, objects):
    root = base.parents[1]
    sys.path.insert(0, str(root / "tools"))
    from byte_progress import compare
    from elf_index import sections
    from fde_extents import fde_extents
    old = json.loads(pinned(base/HSE/"census.json",
        "41c6b3bb0ec561d5d4c9395350420bf18436a03c4da2e3fe5e96cbeee33c64c2"))
    prior = pinned(base/HSE/"bodies.bin", "b7016cd659bbbb8b289cef467e3db9b6a5942a1a4f49049626ec9adb711eb0f0")
    sibling = json.loads(pinned(base/SIB/"census.json",
        "22f17c07ad110d394945b339b825549cbbe1e2f1c1a6960c995ebaaba3212303"))
    stake = json.loads(pinned(base/STAKE/"records.json",
        "ac27032634f0545b77768e5b843a4af1c1765a91a6c4bc70099d9e63337afab8"))
    stock = pinned(base/STAKE/"bodies.bin", "a9d7896ab43f1a4ef3cf14cb3ac09c3bc9c5c36bbf073b603d18b37f13116442")
    writers = json.loads(pinned(base/RECORDS/"records.json",
        "d197d639ee6dd657894a3ced42d1505ed88320718dbdb0ca4875936f3b67081f"))
    raw = pinned(base/RECORDS/"bodies.bin", "9d52cae8126474b781072d4173cf35c0300b43e006d8d07d41b7282a15051589")
    require(old["target_sha256"] == sibling["target_sha256"] == stake["target_sha256"] == TARGET,
            "same target")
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

    def details(addr, methods):
        src, refs, data, unit = methods[ROLES[addr]]
        expected = target(addr)
        result = compare(src, expected, fields(refs)) if len(src) == len(expected) else None
        return dict(start=addr, role=ROLES[addr], compiler=unit, source_sha256=digest(src),
                    target_sha256=digest(expected), bytes=len(src), native_bytes=len(expected),
                    comparison=result, relocations=fields(refs))

    methods = compiler(base, objects/"owned/objects")
    support = []
    checked = []
    for v in ROLES:
        entry = details(v,methods)
        if v != START:
            support.append(entry)
        if v == 0x44a61d0:
            require(entry["bytes"] == 283 and entry["native_bytes"] == 322, "decimal control")
            continue
        require(entry["comparison"]["relocation_qualified"], "direct literal comparison " + hex(v))
        src, links, data, unit = methods[ROLES[v]]
        refs = {p:(k,s) for p,k,a,s in links}
        for p,w in EDGES.get(v,{}).items():
            opcode = 0xe9 if (v,p) in ((CALLER,21),(0x2ebfd30,187),(0x2ed8fc0,21)) else 0xe8
            require(refs[p] == (4, methods[ROLES[w]][3]["mangled"]) and address(v,p) == w and
                    target(v)[p-1] == src[p-1] == opcode, f"typed edge {v:#x}+{p}")
            checked.append([v,p,w])
        for p,key in KEYS.get(v,{}).items():
            require(refs[p][0]==2 and data[p]==key and
                    read(".rodata",address(v,p),len(key))==key, f"key {v:#x}+{p}")
        if v in (CALLER,RECORD,0x2ed8fc0):
            p = 440 if v==RECORD else 46
            require(refs[p][0]==9 and "serde_json::error::Error::syntax" in demangle(refs[p][1]) and
                    slots[address(v,p)]==0x5c54800, "error slot")
        if v == 0x2edf980:
            require(refs[23]==(9,methods["typed::decimal"][3]["mangled"]) and
                    slots[address(v,23)]==0x44a61d0, "decimal destination")
    body, links, data, unit = methods[ROLES[START]]
    require(len(body)==648 and len(links)==13 and len(EDGES[START])==10, "full entry")
    refs = {p:(k,s) for p,k,a,s in links}
    require(refs[399][0]==2 and refs[410][0]==9 and demangle(refs[410][1])=="core::panicking::panic" and
            slots[address(START,410)]==0x1680e60, "panic destination")
    location = address(START,399)
    native_path = read(".rodata",slots[location],
                       struct.unpack("<Q",read(".data.rel.ro",location+8,8))[0])
    require(native_path.endswith(b"/serde_json/src/ser.rs") and data[399][16:] ==
            read(".data.rel.ro",location+16,8) == struct.pack("<II",641,42), "panic line and column")
    rel = fields(links)
    borrowed = compiler(base, objects/"borrowed/objects")
    controls = [details(a, borrowed) for a in (CALLER,START,RECORD)]
    require([len(c["comparison"]["non_relocation_difference_offsets"]) for c in controls] == [0,19,6],
            "borrowed coin control")

    row = old["records"][INDEX]
    uid = "node115-i3929-hse2-2ebb420"
    current, = sibling["records"]
    hist, = [r for r in stake["records"] if r["start"]==SIBLING]
    stake_src = stake["sources"][hist["source"]]
    source = stock[stake_src["offset"]:stake_src["offset"]+648]
    require(row["id"]==current["id"]==uid and row["start"]==current["start"]==START and
            row["end"]==current["end"]==frames[START] and current["sibling_start"]==SIBLING and
            current["source_offset"]==stake_src["offset"]==18227 and
            row["dependency"]==current["dependency"]=="vendored-crates" and
            row["relocations"]==current["relocations"]==stake_src["relocations"]==rel and
            row["target_body_sha256"]==current["target_body_sha256"]==digest(target(START)) and
            digest(source)==current["source_body_sha256"]==stake_src["sha256"] and source==body,
            "sibling result")
    prev = prior[row["source_offset"]:row["source_offset"]+648]
    before = compare(prev,target(START),rel)
    require(digest(prev)==row["source_body_sha256"]==current["replaced_source_body_sha256"] and
            before["raw_equal_bytes"]==600 and before["non_relocation_difference_offsets"]==
            [234,235,237,241,245,302,306] and not before["relocation_qualified"], "old negative")
    domain = sorted(v for v in frames if frames[v]==v+648)
    scores = {v:compare(body,target(v),rel) for v in domain}
    matches = [v for v in domain if scores[v]["relocation_qualified"]]
    require(matches==[START,SIBLING], "literal aliases")
    comp = scores[START]
    require(comp["raw_equal_bytes"]==607 and comp["equal_non_relocation_bytes"]==596, "comparison")
    locations = [[p,address(START,p),address(SIBLING,p)] for p,k,a,s in links]
    require([p for p,x,y in locations if x==y]==[410] and
            all(address(SIBLING,p)==0x51ccfc0 for p in (221,295)), "sibling destinations")
    distinct = []
    for a,label in [(RECORD,"SpotAssetCtxApi"),(0x51ccfc0,"OrderAuxEvent")]:
        record, = [r for r in writers["records"] if r["start"]==a]
        src = raw[record["source_offset"]:record["source_offset"]+record["size"]]
        match = compare(src,target(a),record["relocations"])
        require(match["relocation_qualified"] and record["family_name"]==label and
                digest(src)==record["source_body_sha256"] and
                digest(target(a))==record["target_body_sha256"], "wave 4 record")
        if a==RECORD:
            require(src==methods[ROLES[a]][0] and
                    sorted(x.decode() for p,x in KEYS[a].items() if p!=402)==record["authenticated_strings"],
                    "same record projection")
        distinct.append(dict(start=a,bytes=len(src),name=label,source_sha256=digest(src),
                             target_sha256=digest(target(a)),keys=record["authenticated_strings"]))
    require([r["bytes"] for r in distinct]==[496,401], "incompatible records")
    print("HSE2 600/648 with 7 literal differences. Sibling 607/648 with 12 unequal destinations.")
    print("SpotAssetCtxApi 496 B vs OrderAuxEvent 401 B at +221 and +295.")
    print(f"{len(domain)} equal extents, two literal matches, one same-build typed record.")
    print(f"0x2ebb420 607/648 raw, 596/596 literal, 13 unplaced. {len(checked)} typed edges.")
    print("Borrowed coin rejected with 19 entry and 6 record literals. Decimal helper 283/322 B.")
    record = dict(id=uid,start=START,end=frames[START],symbol=ROLES[START],compiler=unit,
                  source_offset=0,source_body_sha256=digest(body),target_body_sha256=digest(target(START)),
                  relocations=rel,comparison=comp,previous_index=INDEX,previous_sha256=digest(prev),
                  previous_comparison=before,sibling_comparison=scores[SIBLING],sibling_edges=locations,
                  writers=distinct,typed_edges=checked,helpers=support,borrowed_control=controls,
                  domain=domain,scores=[[r["raw_equal_bytes"],len(r["non_relocation_difference_offsets"])]
                                        for r in scores.values()])
    start, size = START, len(body)
    occupied = {f["offset"] + j for f in rel for j in range(4)}
    for p in set(range(size)) - occupied:
        bad = bytearray(body)
        bad[p] ^= 1
        require(not compare(bytes(bad), target(start), rel)["relocation_qualified"], "corrupt literal")
    for i, field in enumerate(rel):
        require(not compare(body, target(start), rel[:i]+rel[i+1:])["relocation_qualified"],
                "missing RELA")
        p = field["offset"]
        bad = bytearray(target(start))
        bad[p] ^= 1
        require(compare(body, bytes(bad), rel)["relocation_qualified"] and
                start + p + 4 + struct.unpack_from("<i", bad, p)[0] != address(start, p),
                "literal equality alone misses a changed edge")
    for shift in (-1, 1):
        require(not compare(body, read(".text", start+shift, size), rel)["relocation_qualified"],
                "shifted FDE")
    print("Rejected 596 flips, 13 missing fields and 2 shifted starts. Detected 13 changed destinations.")
    report = dict(target_sha256=TARGET, source_sha256=digest(body), records=[record])
    return {"comparison.json": (json.dumps(report, separators=(",", ":"), sort_keys=True) + "\n").encode(), "bodies.bin": body}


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


