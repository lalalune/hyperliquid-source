"""Rebuild and check the MessagePack collection field writers on node #115."""

import argparse
from hashlib import sha256
import json
from functools import cache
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
WRITER = "&mut rmp_serde::encode::FallibleWriter"
ROLE = (f"<rmp_serde::encode::Compound<{WRITER}, rmp_serde::config::DefaultConfig> "
        "as serde_core::ser::SerializeStruct>::serialize_field::")
VEC = "alloc::vec::Vec<typed::Order>"
SET = "alloc::collections::btree::set::BTreeSet<u64>"
BUF = "alloc::vec::Vec<u8>"
TYPES = {
    VEC: (0x260f920, 104, b"children", 0x459108, 0x21f6dd0, "Order", 0x25ddab0, 582, 706),
    SET: (0x282e020, 131, b"halted_assets", 0x5f6a93, 0x225f810, "Risk", 0x27502f0, 499, 1074),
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


@cache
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
            if not any(key in name for key in ("Order", "Risk", "serialize_field", "collect_seq",
                                                "write_str", "write_uint", "write_array_len",
                                                "MaybeUnknownLengthCompound")):
                continue
            if "3rmp" not in name and "9rmp_serde" not in name:
                continue
            if not any(x in name for x in ("write_str","write_uint","write_array_len")):
                role = demangle(name)
                if not (role.startswith(("<typed::Order as", "<typed::Risk as")) or
                        ("SerializeSeq>::end" in role and "MaybeUnknownLengthCompound" in role) or
                        (("serialize_field::" in role or "collect_seq::" in role) and
                         any(role.endswith(item+">") for item in TYPES))):
                    continue
            body = obj.symbol_bytes(fn)
            require(not offset and body == obj.section(sec), "whole compiler STT_FUNC")
            refs = sorted((p, k, a, parser["name"](obj, ref)) for p,k,a,ref in obj.rels(sec))
            keys = {p: obj.section(t[2]) if t[1] == 3 else obj.symbol_bytes(t)
                    for p,k,a,t in obj.rels(sec) if k == 2 and t[1] in (1,3) and t[2]}
            require(name not in methods, "distinct compiler symbol "+name)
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

    def target(v):
        return read(".text", v, frames[v] - v)

    def witness(name, dest):
        code, links, _ = methods[name]
        raw = target(dest)
        result = compare(code, raw, fields(links)) if len(code) == len(raw) else None
        return dict(role=demangle(name), start=dest, bytes=len(code), native_bytes=len(raw),
                    compiler_sha256=digest(code), target_sha256=digest(raw), comparison=result)


    def archive(directory, doc, doc_pin, code_pin, starts):
        page = json.loads(pinned(base/directory/doc, doc_pin))
        require(page.get("target_binary", page.get("target", {})).get("sha256",
                    page.get("target_sha256")) == TARGET, "archive target")
        blob = pinned(base/directory/"bodies.bin", code_pin)
        for v in starts:
            x, = [r for r in page["records"] if r["start"] == v]
            off = x["source_offset"]
            raw = target(v)
            body = blob[off:off+len(raw)]
            require(x["end"] == frames[v] and digest(body) == x["source_body_sha256"] and
                    x.get("target_body_sha256", digest(raw)) == digest(raw), "archived STT_FUNC")
            comp = compare(body, raw, x["relocations"])
            require(comp["relocation_qualified"], "archived compiler agreement")
            symbol = x.get("symbol", x.get("source_symbol"))
            archives[v] = dict(start=v, end=frames[v], packet=directory, symbol=symbol,
                               compiler_sha256=digest(body), native_sha256=digest(raw), comparison=comp)

    archives = {}
    archive("RE-005-node115-wave20-rmp-serde-a-census", "windows.json",
        "f2a304f0613ec250fa25763be953104a1f81d6d8d7c037c51cff1438c7116c96",
        "46402e8afcb11ecb26387406ec4007448d8257485863890e423e73df54babfaf",
        [0x21f6dd0,0x25e7940,0x25e8750,0x25e9c70,0x25e9f10])
    archive("RE-002-i3929-rmp-seq-layouts", "records.json",
        "ca20bbdd2b41930711a45cd726d4d394da278ce2d44ead195baadde707fc6b27",
        "296c5a11bb13a3a805ef58ef49d318aaffccb26b4a80bb32daf5736f3e90784c", [0x225f810])
    archive("RE-002-node115-sysroot-residual-census", "census.json",
        "38e8cb00c4889f5e9a790219ffca0b1b254549331307ac4f1e3940e05816acdf",
        "2f6df753c73de0242118fe37f2cd18dd29ce7842b1ace3729c4da7fccb633d14", [0x2386c70])
    iterator = demangle(archives[0x2386c70]["symbol"])
    require(iterator == ("<alloc::collections::btree::map::Iter<u64, alloc::collections::btree::set_val::"
                         "SetValZST> as core::iter::traits::iterator::Iterator>::next"), "set iteration")
    for v in (0x25e7940,0x25e8750,0x25e9c70,0x25e9f10):
        original, = (x for x in linked["records"] if x["id"] == f"node115-w20-rmp-serde-a-{v:x}")
        require(original["unlinked_sha256"] == archives[v]["compiler_sha256"] and
                original["sha256"] == archives[v]["native_sha256"], "archive identities")

    def literal(pc, reg, length, value):
        require(read(".text", pc, 3) == bytes.fromhex("488d"+reg), "native key lea")
        pos = address(pc, 3)
        require(read(".rodata",pos,len(value)) == value and read(".text",pc+length,4) ==
                struct.pack("<I",len(value)), "neighboring literal")
        return [pc, pos, value.decode()]

    neighbors = [
        literal(0x25ddd41, "15", 13, b"triggerPx"),
        literal(0x25ddd89, "15", 13, b"isPositionTpsl"),
        literal(0x2750631, "35", 8, b"total_non_bridge_deposit"),
        literal(0x27506cf, "15", 13, b"bridge2_withdraw_fee"),
        literal(0x282e09e, "05", 8, b"daily_exchange_scaled_and_raw_vlms"),
        literal(0x2750738, "15", 13, b"override_max_signed_distances_from_oracle"),
    ]
    require(call(0x27502f0, 0x2750703-0x27502f0) == 0x282e080 and
            read(".text",0x275064f,7) == bytes.fromhex("498b97b0040000"), "risk field context")
    direct_edges = {0x21f6dd0: {127:0x25e7940,196:0x25ddab0,250:0x25ddab0,330:0x227e2e0,
                                510:0x25ddab0,556:0x25ddf30},
                    0x225f810: {149:0x25e7940,308:0x2386c70,335:0x25e9c70,362:0x25e9f10,436:0x227e2e0}}
    edges = []
    for start, calls in direct_edges.items():
        for p, dest in calls.items():
            require(call(start, p) == dest and dest in frames, "sequence callee")
            edges.append([start,p,dest])
    require(read(".text",0x21f6dd0+33,7) == bytes.fromhex("4869eaa8000000") and
            read(".text",0x225f810+328,3) == bytes.fromhex("488b10"), "168 stride and 64-bit load")
    require([archives[v]["comparison"]["raw_equal_bytes"] for v in direct_edges] == [798,546],
            "archive sequences")

    def sequence(role, writer=WRITER):
        return (f"<&mut rmp_serde::encode::Serializer<{writer}> as serde_core::ser::Serializer>"
                f"::collect_seq::<&{role}>")

    def parent(role, writer=WRITER):
        return (f"<typed::{role} as serde_core::ser::Serialize>::serialize::"
                f"<&mut rmp_serde::encode::Serializer<{writer}>>")

    def named(role):
        name, = [n for n in methods if demangle(n) == role]
        return name

    def ref(name, p):
        symbol, = [s for q,k,a,s in methods[name][1] if q==p and k==4 and a==-4]
        require(methods[name][0][p:p+4] == bytes(4), "unmodified compiler call")
        return symbol

    controls, records = {}, []
    blob = b""
    domain = sorted(v for v in frames if frames[v] == v+96)
    for variant in ("control","actual"):
        methods, units = compiler(base, objects/variant/"objects")
        for item,(start,index,key,pos,seq,owner,caller,cp,np) in TYPES.items():
            outer = named(parent(owner))
            projection = witness(outer, caller)
            if item == VEC:
                counts = 874,1142
                src = "498d56304889e74c89fee8"
                native = "498d5630488d7c24084c89fee8"
                serial = {541:b"triggerPx",607:b"isPositionTpsl"}
            else:
                counts = 571,1561
                src = "4981c6c8040000488d7c24084c89fe4c89f2e8"
                native = "498d97c8040000488d7c24084c89f6e8"
                serial = {209:b"total_non_bridge_deposit",430:b"bridge2_withdraw_fee"}
            require((projection["bytes"],projection["native_bytes"]) == counts and
                    all(methods[outer][2][p]==value for p,value in serial.items()), "partial projection")
            require(methods[outer][0][:cp].endswith(bytes.fromhex(src)) and
                    target(caller)[:np].endswith(bytes.fromhex(native)) and
                    call(caller,np)==start, "matching offsets and field calls")
            fn = ref(outer,cp)
            require(demangle(fn) == ROLE+"<"+item+">", "typed field")
            body, links, keys = methods[fn]
            raw = target(start)
            collect = ref(fn,6)
            string = ref(fn,43)
            require(collect == ref(fn,70) == named(sequence(item)) and
                    demangle(string)==f"rmp::encode::str::write_str::<{WRITER}>" and
                    [(p,k,a) for p,k,a,s in links] == [(6,4,-4),(18,2,-4),(43,4,-4),(70,4,-4)] and
                    all(body[p:p+4]==bytes(4) for p,k,a,s in links), "unmodified links")
            require(len(body)==len(raw)==96 and body[26:30]==struct.pack("<I",len(key)) and
                    raw[4:6]==raw[68:70]==b"\x0f\x84" and raw[15:18]==bytes.fromhex("488d05") and
                    address(start,6)==address(start,70)==seq and call(start,43)==0x25e8750 and
                    address(start,18)==pos and read(".rodata",pos,len(key))==key, "native field")
            rel = fields(links)
            comp = compare(body, raw, rel)
            require(comp["relocation_qualified"] and
                    comp["raw_equal_bytes"]==comp["equal_non_relocation_bytes"]==80, "all literals")
            if variant=="control":
                require(keys=={18:key[:-1]+b"x"}, "same length wrong key")
                controls[item] = dict(key=keys[18].decode(), compiler=units[fn],
                                      sha256=digest(body), comparison=comp)
                continue
            require(keys=={18:key} and digest(body)==controls[item]["sha256"] and
                    key.decode()!=controls[item]["key"], "literal proof independent of code shape")
            support = [projection,witness(collect,seq),witness(string,0x25e8750)]
            require((support[2]["bytes"],support[2]["native_bytes"])==(1307,1184), "string difference")
            if item == VEC:
                require(support[1]["compiler_sha256"]==archives[seq]["compiler_sha256"] and
                        support[1]["comparison"]==archives[seq]["comparison"] and
                        all(ref(collect,p)==outer for p in (196,250,510)), "recursive serialization")
                buffered = ref(collect,556)
                require(demangle(buffered)==parent("Order", BUF), "buffer serialization")
                support.extend([witness(buffered,0x25ddf30),witness(named(sequence(item,BUF)),seq)])
                require((support[3]["bytes"],support[3]["native_bytes"])==(1190,1401) and
                        support[4]["comparison"]["non_relocation_difference_offsets"]==[52,405,410,420],
                        "buffered writer controls")
                p_len,p_end = 127,330
            else:
                require((support[1]["bytes"],support[1]["native_bytes"])==(1035,589),
                        "inlined iterator difference")
                for p,d,w,counts in [(602,0x25e9c70,WRITER,(788,658)),(678,0x25e9f10,BUF,(926,901))]:
                    symbol = ref(collect,p)
                    helper = witness(symbol,d)
                    require(demangle(symbol)==f"rmp::encode::uint::write_uint::<{w}>" and
                            (helper["bytes"],helper["native_bytes"])==counts, "unsigned set elements")
                    support.append(helper)
                p_len,p_end = 68,818
            count = witness(ref(collect,p_len),0x25e7940)
            end = witness(ref(collect,p_end),0x227e2e0)
            require(count["compiler_sha256"]==archives[0x25e7940]["compiler_sha256"] and
                    count["role"]==f"rmp::encode::write_array_len::<{WRITER}>" and
                    "SerializeSeq>::end" in end["role"] and
                    (end["bytes"],end["native_bytes"])==(436,446), "array length and end")
            support.extend([count,end])

            row = old["records"][index]
            off = row["source_offset"]
            prev = prior[off:off+96]
            require(row["id"] == f"node115-i3929-hse3-{start:x}" and row["start"]==start and
                    row["end"]==frames[start] and row["dependency"]=="vendored-crates" and
                    row["crate"]=="rmp_serde" and row["relocations"]==rel and
                    row["source_body_sha256"]==digest(prev) and row["target_body_sha256"]==digest(raw),
                    "HSE3 ownership")
            before = compare(prev,raw,rel)
            require(before["non_relocation_difference_offsets"] == [26] and prev[26]==2 and
                    before["raw_equal_bytes"]==79 and not before["relocation_qualified"], "HSE3 negative")
            scores = [compare(body,target(v),rel) for v in domain]
            candidates = [v for v,r in zip(domain,scores) if r["relocation_qualified"]]
            # The same name occurs in two further copies with other helper addresses.
            shapes = [[v,address(v,18),address(v,6),call(v,43),address(v,70)] for v in candidates]
            expected = [[start,pos,seq,0x25e8750,seq]]
            if item==SET:
                expected.extend([[0x44fb810,0x7d1a72,0x41614a0,0x41c6110,0x41614a0],
                                 [0x5b6a250,0x93e861,0x52a33b0,0x57cf860,0x52a33b0]])
            require(shapes==expected and all(read(".rodata",p,len(key))==key for v,p,s,w,t in shapes),
                    "retain all key and callee aliases")
            typed = [v for v,p,s,w,t in shapes if s==t==seq and w==0x25e8750]
            require(typed==[start], "distinct callee set")
            sibling, = [x[0] for x in TYPES.values() if x[0]!=start]
            require(compare(body,target(sibling),rel)["non_relocation_difference_offsets"]==[26],
                    "wrong collection")
            occupied = {p+j for p,k,a,s in links for j in range(4)}
            require(len(occupied)==16, "disjoint operands")
            for p in set(range(96))-occupied:
                bad = bytearray(body)
                bad[p] ^= 1
                require(not compare(bytes(bad),raw,rel)["relocation_qualified"], "corrupt literal")
            for i, field in enumerate(rel):
                require(not compare(body,raw,rel[:i]+rel[i+1:])["relocation_qualified"], "missing RELA")
                p = field["offset"]
                bad = bytearray(raw)
                bad[p] ^= 1
                require(compare(body,bytes(bad),rel)["relocation_qualified"] and
                        start+p+4+struct.unpack_from("<i",bad,p)[0]!=address(start,p),
                        "masked comparison misses changed destination")
            for shift in (-1,1):
                require(not compare(body,read(".text",start+shift,96),rel)["relocation_qualified"],
                        "shifted FDE")
            records.append(dict(id=row["id"], start=start, end=frames[start], symbol=demangle(fn),
                compiler=units[fn], key=key.decode(), key_address=pos, sequence=seq, source_offset=len(blob),
                caller=[caller,np,cp], support=support, source_body_sha256=digest(body),
                target_body_sha256=digest(raw), relocations=rel, comparison=comp,
                previous_index=index, previous_sha256=digest(prev), previous_comparison=before,
                wrong_key=controls[item], same_shape=shapes, typed=typed,
                scores=[[r["raw_equal_bytes"], len(r["non_relocation_difference_offsets"])] for r in scores]))
            blob += body
            print(hex(start), key.decode(), "79 -> 80/96,", len(candidates),"key and code matches in",len(domain),
                  "FDEs, 1 with these callees. No helper credit.")
    require(records[0]["source_body_sha256"]!=records[1]["source_body_sha256"], "distinct compiler bodies")
    print("Rejected 160 flips, 8 missing RELA, 4 shifts, 2 sibling and 2 equal-size key controls.")
    print("Detected 8 changed destinations. No placement, 0 raw exact.")
    report = dict(target_sha256=TARGET, source_sha256=digest(blob), records=records,
                  archives=list(archives.values()), iterator=iterator, neighbors=neighbors, edges=edges, domain=domain)
    return {"comparison.json": (json.dumps(report,separators=(",",":"), sort_keys=True)+"\n").encode(), "bodies.bin":blob}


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

