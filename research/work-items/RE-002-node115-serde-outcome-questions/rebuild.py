"""Rebuild and check the typed JSON outcome and question entries on node #115."""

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
CALLER = 0x2f16a00
QUESTIONS, OUTCOMES, DEPLOYERS = 0x2ec3740, 0x2ec5b60, 0x2ec9150
QUESTION, OUTCOME, NAMED = 0x2f164a0, 0x2f16b80, 0x2f19950
ESCAPE, RESERVE, EXTEND = 0x2ecabd0, 0x2ef3770, 0x2ee9e50
ID, SET, DIGITS = 0x2ebb830, 0x2ec5f70, 0x2ee1ee0
INFO = "RE-012-i3921-info-api-outcome-meta-115"
RECORDS = "RE-001-node115-first-party-serialize-wave4-census"
WRITER = "&mut alloc::vec::Vec<u8>"
COMPACT = f"{WRITER}, serde_json::ser::CompactFormatter"
COMPOUND = f"<serde_json::ser::Compound<{COMPACT}> as serde_core::ser::"
MAP = COMPOUND + "SerializeMap>::serialize_entry::<str, "
FIELD = COMPOUND + "SerializeStruct>::serialize_field::<"
SER = f" as serde_core::ser::Serialize>::serialize::<&mut serde_json::ser::Serializer<{WRITER}>>"
BSET = "alloc::collections::btree::set::BTreeSet<typed::wire::"
NAMED_SET = MAP + BSET + "OutcomeId>>"
ROLES = {
    CALLER: "<typed::wire::OutcomeMeta" + SER,
    OUTCOME: "<typed::wire::Outcome" + SER,
    QUESTION: "<typed::wire::Question" + SER,
    QUESTIONS: MAP + "alloc::vec::Vec<typed::wire::Question>>",
    OUTCOMES: MAP + "alloc::vec::Vec<typed::wire::Outcome>>",
    DEPLOYERS: MAP + "alloc::vec::Vec<typed::wire::Deployer>>",
    NAMED: FIELD + BSET + "OutcomeId>>",
    ID: MAP + "typed::wire::OutcomeId>",
    SET: MAP + BSET + "SettledId>>",
    DIGITS: f"<&mut serde_json::ser::Serializer<{WRITER}> as serde_core::ser::Serializer>::serialize_u64",
    ESCAPE: f"serde_json::ser::format_escaped_str_contents::<{COMPACT}>",
    RESERVE: "<alloc::raw_vec::RawVecInner<_>>::reserve::do_reserve_and_handle::<alloc::alloc::Global>",
    EXTEND: "<alloc::vec::Vec<u8>>::extend_from_slice",
    0x2ebfd30: MAP + "typed::Scale>",
    0x2ebc990: MAP + "alloc::string::String>",
    0x2ebe140: MAP + "[typed::wire::Side; 2: usize]>",
    0x2ec25a0: MAP + "typed::wire::Token>",
    0x2ebb1b0: MAP + "core::option::Option<alloc::string::String>>",
}
EDGES = {
    CALLER: {110: OUTCOMES, 156: QUESTIONS, 198: DEPLOYERS, 244: 0x2ebfd30, 290: EXTEND, 362: RESERVE},
    OUTCOME: {119: ID, 161: 0x2ebc990, 204: 0x2ebc990, 247: 0x2ebe140, 290: 0x2ec25a0,
              334: 0x2ebb1b0, 380: 0x2ebfd30, 425: EXTEND, 498: RESERVE},
    QUESTION: {77: ID, 122: 0x2ebc990, 168: 0x2ebc990, 214: ID, 237: NAMED,
               278: SET, 324: EXTEND, 392: RESERVE},
    NAMED: {21: SET},
    QUESTIONS: {103: ESCAPE, 221: QUESTION, 295: QUESTION,
                **{p: RESERVE for p in (334, 443, 482, 515, 548, 593, 635)}},
    OUTCOMES: {103: ESCAPE, 221: OUTCOME, 295: OUTCOME,
               **{p: RESERVE for p in (340, 449, 488, 521, 554, 599, 641)}},
    SET: {435: DIGITS, 705: DIGITS},
    ID: {173: DIGITS},
    DIGITS: {398: RESERVE},
}
KEYS = {
    CALLER: {92: b"outcomes", 141: b"questions", 183: b"deployers", 226: b"feeScale", 280: b"}"},
    QUESTION: {62: b"question", 104: b"name", 153: b"description", 199: b"fallbackOutcome",
               260: b"settledNamedOutcomes", 314: b"}"},
    OUTCOME: {106: b"outcome", 145: b"name", 191: b"description", 234: b"sideSpecs",
              277: b"quoteToken", 321: b"venue", 364: b"deployerFeeScale", 415: b"}"},
    NAMED: {11: b"namedOutcomes"},
    QUESTIONS: {392: b"internal error: entered unreachable code"},
    OUTCOMES: {398: b"internal error: entered unreachable code"},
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
            if role not in ROLES.values() and role!=NAMED_SET:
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
    meta = json.loads(pinned(base/INFO/"records.json",
        "5bf661ec97c05dd998162c64e26d09f6279a9832bb7b8e2ac216fe634d315d2e"))
    outer = pinned(base/INFO/"bodies.bin", "a138cd6959b1bc2614332456e031a3841cfe6c8f31d6309aa17ec377e5cbb634")
    writers = json.loads(pinned(base/RECORDS/"records.json",
        "d197d639ee6dd657894a3ced42d1505ed88320718dbdb0ca4875936f3b67081f"))
    raw = pinned(base/RECORDS/"bodies.bin", "9d52cae8126474b781072d4173cf35c0300b43e006d8d07d41b7282a15051589")
    require(old["target_sha256"] == meta["sha256"] == TARGET, "same target")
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

    methods = compiler(base, objects/"decimal/objects")
    old_methods = compiler(base, objects/"old/objects")
    current = compiler(base, objects/"current/objects")
    wrong = compiler(base, objects/"wrong/objects")
    exact = [QUESTIONS, OUTCOMES, CALLER, QUESTION, OUTCOME, NAMED, ESCAPE, RESERVE, EXTEND,
             DEPLOYERS, 0x2ebc990, DIGITS]
    for v in exact:
        require(details(v, methods)["comparison"]["relocation_qualified"], "literal " + hex(v))
    helpers = [details(v,methods) for v in ROLES if v not in (QUESTIONS,OUTCOMES)]
    checked = []
    literals = []
    for v, edges in EDGES.items():
        src, links, data, unit = methods[ROLES[v]]
        refs = {p:(k,s) for p,k,a,s in links}
        for p,w in edges.items():
            opcode = 0xe9 if v==NAMED else 0xe8
            role = NAMED_SET if v==NAMED and w==SET else ROLES[w]
            require(refs[p] == (4, methods[role][3]["mangled"]) and address(v,p) == w and
                    target(v)[p-1] == src[p-1] == opcode, f"typed edge {v:#x}+{p} {refs[p]} {role}")
            checked.append([v,p,w])
        for p,key in KEYS.get(v,{}).items():
            require(refs[p][0]==2 and data[p]==key and
                    read(".rodata",address(v,p),len(key))==key, f"key {v:#x}+{p}")
            literals.append([v,p,address(v,p),key.decode()])
        syntax = {CALLER:318, QUESTION:352, OUTCOME:453, NAMED:46}
        if v in syntax:
            p = syntax[v]
            require(refs[p][0]==9 and "serde_json::error::Error::syntax" in demangle(refs[p][1]) and
                    slots[address(v,p)]==0x5c54800, "error slot")
            require(set(refs)==set(edges)|set(KEYS[v])|{p}, "all writer references")
        if v in (OUTCOMES,QUESTIONS):
            loc = 399 if v==QUESTIONS else 405
            pc = loc+11
            require(refs[loc][0]==2 and refs[pc][0]==9 and demangle(refs[pc][1])=="core::panicking::panic"
                    and slots[address(v,pc)]==0x1680e60, "panic slot")
            address_of_location = address(v,loc)
            length = struct.unpack("<Q", read(".data.rel.ro", address_of_location+8, 8))[0]
            path = read(".rodata",slots[address_of_location],length)
            require(path.endswith(b"/serde_json/src/ser.rs") and data[loc][16:] ==
                    read(".data.rel.ro",address_of_location+16,8) == struct.pack("<II",641,42), "panic site")
            require(set(refs)==set(edges)|set(KEYS[v])|{loc,pc}, "all entry references")

    for v in (CALLER, OUTCOME):
        row, = [r for r in meta["records"] if r["start"]==v]
        body, refs, _, _ = methods[ROLES[v]]
        index = row["source_offset"]
        require(row["end"]==frames[v] and digest(target(v))==row["target_sha256"] and
                digest(body)==row["source_body_sha256"] and body==outer[index:index+len(body)]
                and fields(refs)==row["relocations"] and
                [address(v,p) for p,k,a,s in refs]==[int(x,16) for x in row["destinations"]], "info record")
    row, = [r for r in writers["records"] if r["start"]==QUESTION]
    index = row["source_offset"]
    body, refs, _, _ = methods[ROLES[QUESTION]]
    require(body==raw[index:index+408] and digest(body)==row["source_body_sha256"] and
            digest(target(QUESTION))==row["target_body_sha256"] and row["family_name"]=="SettledQuestionApi"
            and row["authenticated_strings"]==sorted(x.decode()for x in KEYS[QUESTION].values()if x!=b"}"),
            "question record")

    previous = [details(v,old_methods) for v in (CALLER,QUESTION,OUTCOME,QUESTIONS,OUTCOMES)]
    require([r["bytes"] for r in previous]==[378,427,514,514,536], "original projection")
    wrong_key = [details(v,wrong) for v in (CALLER,QUESTIONS,OUTCOMES)]
    require(all(wrong[ROLES[v]][0]==methods[ROLES[v]][0] for v in (CALLER,QUESTIONS,OUTCOMES))
            and wrong[ROLES[CALLER]][2][141]==b"questionx" and
            wrong[ROLES[CALLER]][2][141]!=KEYS[CALLER][141], "same-code false key control")
    controls = [details(v,current) for v in (CALLER,QUESTION,OUTCOME,QUESTIONS,OUTCOMES,ID,SET)]
    require([r["bytes"] for r in controls]==[378,408,514,648,654,495,1522], "itoa 1.0.19")
    require(all(current[ROLES[v]][0]==methods[ROLES[v]][0] for v in
                (CALLER,QUESTION,OUTCOME,QUESTIONS,OUTCOMES)), "same outer code")
    require(methods[NAMED_SET][0] == methods[ROLES[SET]][0] and
            fields(methods[NAMED_SET][1]) == fields(methods[ROLES[SET]][1]) and
            methods[NAMED_SET][3] != methods[ROLES[SET]][3], "two set specializations")
    set_control = details(SET,dict(methods, **{ROLES[SET]:methods[NAMED_SET]}))
    set_control["role"] = NAMED_SET
    require(details(ID, methods)["comparison"]["non_relocation_difference_offsets"]==[166,168,169,171]
            and set_control["comparison"]["non_relocation_difference_offsets"]==
            [426,428,429,430,431,432,433,698,699,700,701,702,703], "unchanged load-order negatives")

    print(f"Outer metadata and both row writers corroborated. {len(checked)} direct edges and {len(literals)} keys/literals.")
    print("Old question record 427/408 bytes, entries 514/648 and 536/654. Same-code questionx key rejected.")
    print("itoa 1.0.19 ID and set entries 495/387 and 1522/1277. 1.0.11 leaves 4 and 13 literal differences.")
    print("1.0.11 unsigned writer 399/434 raw and no literal differences. All helpers uncredited.")
    archive = b""
    entries = []
    for v, n, ix, scores_expected in [(QUESTIONS,648,477,(600,607,596)), (OUTCOMES,654,479,(590,613,602))]:
        row = old["records"][ix]
        uid = f"node115-i3929-hse2-{v:x}"
        body, links, data, unit = methods[ROLES[v]]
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
        require(matches==[v] and (before["raw_equal_bytes"], comp["raw_equal_bytes"],
                comp["equal_non_relocation_bytes"])==scores_expected, "unique typed match")
        old_score = before["raw_equal_bytes"]
        raw_score = comp["raw_equal_bytes"]
        print(f"Raw {old_score} to {raw_score}/{n}, all {n-52} literals agree, {len(rel)} unresolved RELA.")
        entries.append(dict(id=uid,start=v,end=frames[v],symbol=ROLES[v],compiler=unit,
                            source_offset=len(archive),source_body_sha256=digest(body),
                            target_body_sha256=digest(target(v)),relocations=rel,comparison=comp,
                            previous_index=ix,previous_sha256=digest(prev),previous_comparison=before,
                            domain=domain,scores=[[s["raw_equal_bytes"],len(s["non_relocation_difference_offsets"])]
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
    print("Rejected 1198 flipped literals, 26 withdrawn relocations and four shifted starts.")
    print("Detected 26 altered destinations passing literal-only comparison.")
    report = dict(target_sha256=TARGET,source_sha256=digest(archive),records=entries,
                  support=helpers,edges=checked,literals=literals,old_model=previous,
                  set_control=set_control,itoa19=controls,wrong_key=wrong_key)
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


