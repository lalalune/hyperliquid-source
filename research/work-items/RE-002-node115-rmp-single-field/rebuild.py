"""Rebuild and check the MessagePack u64 field writer on node #115."""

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
HSE = "RE-002-i3929-harness-same-extent-wave3"
START, CALLER, INDEX = 0x2e47250, 0x2d28220, 151
WRITER = "&mut rmp_serde::encode::FallibleWriter"
ROLE = (f"<rmp_serde::encode::Compound<{WRITER}, rmp_serde::config::DefaultConfig> "
        "as serde_core::ser::SerializeStruct>::serialize_field::")
STATE = ("<typed::order::TwapState as serde_core::ser::Serialize>::serialize::"
         f"<&mut rmp_serde::encode::Serializer<{WRITER}>>")
RMP = {0x25e7670: "write_map_len", 0x25e7940: "write_array_len",
       0x25e8750: "str::write_str", 0x25e9c70: "uint::write_uint"}
KEYS = {122: b"u", 255: b"t", 320: b"n", 402: b"e", 457: b"E"}
EDGES = {51: 0x25e7670, 98: 0x25e7940, 135: 0x25e8750, 188: 0x2eabb50,
         199: 0x25e8750, 223: 0x2e47ca0, 268: 0x25e8750, 292: 0x25e9c70,
         333: 0x25e8750, 378: 0x227e960, 415: 0x25e8750, 436: 0x25e9c70,
         468: START, 489: 0x2e48540}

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
    methods, provenance = {}, {}
    for path in sorted(objects.glob("field.*.rcgu.o")):
        obj = parser["Object"](path.read_bytes())
        for fn in obj.syms:
            name, kind, sec, offset, size = fn
            if not sec or not size or kind != 2:
                continue
            if not any(key in name for key in ("TwapState", "serialize_field", "write_str", "write_uint",
                                                "write_map_len", "write_array_len", "to_hex_raw", "collect_str")):
                continue
            body = obj.symbol_bytes(fn)
            require(not offset and body == obj.section(sec), "whole compiler STT_FUNC")
            refs = sorted((p, k, a, parser["name"](obj, ref)) for p,k,a,ref in obj.rels(sec))
            keys = {p: obj.section(t[2]) for p,k,a,t in obj.rels(sec) if k == 2 and t[1] == 3}
            require(name not in methods, "distinct compiler symbol")
            methods[name] = body, refs, keys
            provenance[name] = dict(object=path.name, section=sec, symbol=name)
    return methods, provenance


def generate(base, objects):
    root = base.parents[1]
    sys.path.insert(0, str(root / "tools"))
    from byte_progress import compare
    from elf_index import sections
    from fde_extents import fde_extents
    old = json.loads(pinned(base / HSE / "census.json",
        "9fd00a10d71ca2d9bfe4a0589d8fe7b19645be98e2ba803675f660a895699ae8"))
    prior = pinned(base / HSE / "bodies.bin",
        "49bde577b926c9d01e93618c215151f39ba18bcd38e27ac061eb4397ed72f2ed")
    linked = json.loads(pinned(base/"RE-002-node115-rmp-encode-link/linked-comparison.json",
        "3b38eac43e897ec8c3096c84a58072212ca80c09ce98cb1ea32447f920db4897"))
    require(old["target_sha256"] == linked["target_sha256"] == TARGET, "target identity")
    archives = {}
    for packet, pin in [
        ("RE-006-node115-orderbook-twap-writers", "3c27e77ad577f58838c453783402723b3226cfa217e0513c64349362594a4554"),
        ("RE-006-node115-orderbook-fde-wave4", "ed36ba77b0f46decfbcca222b372eab79bcc60571a69ade52c1f91f41b417b8e"),
    ]:
        doc = json.loads(pinned(base/packet/"records.json", pin))
        require(doc["target_sha256"] == TARGET, "writer digest")
        for x in doc["records"]:
            archives[x["start"]] = x["source_body_sha256"]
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



    def target(v):
        return read(".text", v, frames[v] - v)

    def witness(name, dest):
        code, links, _ = methods[name]
        raw = target(dest)
        result = compare(code, raw, fields(links)) if len(code) == len(raw) else None
        return dict(role=demangle(name), start=dest, bytes=len(code), native_bytes=len(raw),
                    compiler_sha256=digest(code), target_sha256=digest(raw), comparison=result)

    observations = []
    bodies = []
    for variant in ("record", "simple"):
        methods, units = compiler(base, objects/variant/"objects")
        outer, = (s for s in methods if "TwapState" in s and demangle(s) == STATE)
        caller, operands, keys = methods[outer]
        require(keys == KEYS and len(operands) == len(EDGES) + len(KEYS), "typed caller")
        entry = witness(outer, CALLER)
        require(entry["comparison"]["relocation_qualified"] and entry["bytes"] == 597 and
                entry["comparison"]["raw_equal_bytes"] == 524, "TwapState support only")
        helpers = {}
        for p,k,a,name in operands:
            require(a == -4 and caller[p:p+4] == bytes(4), "untouched caller fields")
            if p in KEYS:
                require(k == 2 and read(".rodata", address(CALLER, p), 1) == keys[p], "field key")
                continue
            dest = EDGES[p]
            if p == 188:
                require(k == 9 and slots[address(CALLER,p)] == dest and
                        demangle(name) == "project_hex::to_hex_raw", "hex proxy")
            else:
                require(k == 4 and call(CALLER, p) == dest, "native call")
            helper = witness(name, dest)
            if dest in helpers:
                require(helper == helpers[dest], "same helper")
            helpers[dest] = helper
            if dest in RMP:
                source, = (x for x in linked["records"] if x["id"] == f"node115-w20-rmp-serde-a-{dest:x}")
                require(helper["role"] == f"rmp::encode::{RMP[dest]}::<{WRITER}>" and
                        helper["compiler_sha256"] == source["unlinked_sha256"] and
                        helper["target_sha256"] == source["sha256"], "original RMP evidence")
            if p in (188, 378) or (variant=="simple" and p==223):
                sizes = {188: (558,398), 378: (283,337), 223: (948,1101)}
                require((helper["bytes"],helper["native_bytes"]) == sizes[p] and helper["comparison"] is None,
                        "retain unequal helpers")
                continue
            require(helper["comparison"]["relocation_qualified"], "whole helper")
            if p in (223,489):
                require(helper["compiler_sha256"] == archives[dest], "prior TwapSpec or size probe")
        syms = {p:s for p,k,a,s in operands}
        require(demangle(syms[223]) == ROLE+"<typed::order::TwapSpec>" and
                demangle(syms[489]) == ROLE+"<typed::order::ExecSz>" and
                demangle(syms[468]) == ROLE+"<u64>", "typed twap fields")
        fn = syms[468]
        body, links, _ = methods[fn]
        require(len(body) == len(target(START)) == 138 and
                links == [(51,4,-4,syms[135]), (73,4,-4,syms[292])], "typed write calls")
        require(call(START,51) == EDGES[135] and call(START,73) == EDGES[292]
                and body[51:55] == body[73:77] == bytes(4), "unchanged RELA")
        require(read(".text",CALLER+450,4) == bytes.fromhex("498b4f38") and
                read(".text",CALLER+454,3) == bytes.fromhex("488d15"), "E value and key")
        rel = fields(links)
        observations.append(dict(variant=variant, compiler=units[fn], caller=entry, helpers=list(helpers.values())))
        bodies.append(body)
        print(variant, "caller", entry["comparison"]["raw_equal_bytes"], "/597",
              "TwapSpec",helpers[0x2e47ca0]["bytes"],"/1101", "hex 558/398 time 283/337")
    require(bodies[0] == bodies[1], "identical field implementations")
    domain = sorted(v for v in frames if frames[v] == v + 138)
    scores = {v: compare(body, target(v), rel) for v in domain}
    qualified = [v for v in domain if scores[v]["relocation_qualified"]]
    require(len(domain) == 170 and qualified == [START], "full domain")
    comp = scores[START]
    require(comp["raw_equal_bytes"] == comp["equal_non_relocation_bytes"] == 130, "equal bytes")
    row = old["records"][INDEX]
    off = row["source_offset"]
    prev = prior[off:off+138]
    require(row["id"] == f"node115-i3929-hse3-{START:x}" and row["start"] == START
            and row["end"] == frames[START] and row["dependency"] == "vendored-crates" and
            row["crate"] == "rmp_serde" and row["relocations"] == rel and
            row["source_body_sha256"] == digest(prev) and row["target_body_sha256"] == digest(target(START)),
            "HSE3 ownership")
    before = compare(prev, target(START), rel)
    require(before["non_relocation_difference_offsets"] == [37] and prev[37] == 2 and body[37] == 1 and
            before["raw_equal_bytes"] == 129 and not before["relocation_qualified"], "negative HSE3")
    record = dict(id=row["id"], start=START, end=frames[START], symbol=ROLE+"<u64>", source_offset=0,
                  source_body_sha256=digest(body), target_body_sha256=digest(target(START)), relocations=rel,
                  previous_index=INDEX, previous_sha256=digest(prev), previous_comparison=before, comparison=comp,
                  observations=observations, domain=domain,
                  scores=[[r["raw_equal_bytes"],len(r["non_relocation_difference_offsets"])] for r in scores.values()])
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
    print("0x2e47250 130/138 before 129, 1 qualified from 170 FDEs. No support credit.")
    print("Rejected 130 flips, 2 missing fields and 2 shifted starts. Detected 2 changed destinations.")
    report = dict(target_sha256=TARGET, source_sha256=digest(body), records=[record])
    return {"comparison.json": (json.dumps(report, separators=(",", ":")) + "\n").encode(), "bodies.bin": body}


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
