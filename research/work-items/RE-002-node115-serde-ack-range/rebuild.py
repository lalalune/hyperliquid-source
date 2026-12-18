"""Verify two corrected HSE1 Serde candidates and the Point vector reader on node #115."""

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
WAVE = "RE-002-node115-thinlto-wave3-census"
TRACKERS = "RE-010-alt-trading-state-json-trackers-and-value/harness/l/src/lib.rs"
HSE = "RE-002-i3929-harness-same-extent-census"
ACK = "RE-012-date-time-display-115"
PRIOR = {0x151b190: (120, 168), 0x22a83b0: (922, 254)}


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


CASES = {
    # Label, compiler length, candidate count, references and key-table offsets.
    0x151b190: ("BugAlertAck", 501, 55, 184, 191, 196,
                [b"code_location", b"last_seen_before"], [(0x1595f40, 676, 0x1596002)]),
    0x22a83b0: ("Range", 394, 103, 237, 244, 265,
                [b"order_sz", b"points"], [(0x1de8960, 849, 0x1de8b2a), (0x27be710, 768, 0x27be83d)]),
    0x2685be0: ("Point", 361, 80, 153, 160, 165,
                [b"o", b"p"], [(0x1e29610, 515, 0x1e296d1)]),
}
MATCHES = {0x151b190: [0x151b190], 0x22a83b0: [0x22a83b0, 0x4516320],
           0x2685be0: [0x2685be0, 0x38b0160]}
OUTER = "<&mut serde_json::de::Deserializer<serde_json::read::StrRead> as serde_core::de::Deserializer>"
VECTOR = "<<alloc::vec::Vec<_> as serde_core::de::Deserialize>::deserialize::VecVisitor<typed::{}>"
OPTION = ("<core::option::Option<typed::Range> as serde_core::de::Deserialize>"
          "::deserialize::<&mut serde_json::de::Deserializer<serde_json::read::StrRead>>")


def compiler(base, objects):
    parser = runpy.run_path(str(base / "RE-001-node115-lock-name/rebuild.py"))
    methods, data = {}, {}
    for path in sorted(objects.glob("read_acks.typed.*.rcgu.o")):
        obj = parser["Object"](path.read_bytes())
        for fn in obj.syms:
            name, kind, sec, offset, size = fn
            if not sec or not size:
                continue
            if kind == 1 and name.startswith("anon."):
                data[name] = obj, fn
            if kind == 2:
                require(not offset and obj.symbol_bytes(fn) == obj.section(sec), "compiler STT_FUNC")
                edges = sorted((p, k, a, parser["name"](obj, ref)) for p, k, a, ref in obj.rels(sec))
                entry = obj.symbol_bytes(fn), edges
                require(name not in methods or methods[name] == entry, "conflicting object")
                methods[name] = entry
    return methods, data


def generate(base, objects):
    root = base.parents[1]
    sys.path.insert(0, str(root / "tools"))
    from byte_progress import compare
    from elf_index import sections
    from fde_extents import fde_extents
    methods, data = compiler(base, objects)
    old = json.loads(pinned(base / HSE / "census.json",
        "a0f9ec4bf74ba8482d995cf1cd2d9c840e880ed7c52bfc872291e463311321cf"))
    prior = pinned(base / HSE / "bodies.bin",
        "01766d1b81aa41e9eef0f90ca444834740834f6f6b18c74a5d14c208c6b86ae3")
    batch = json.loads(pinned(base / ACK / "ack-batch/comparison.json",
        "6660b0921de87d7e8821123145124fefd9d189532ce8d3582e6e148121a8ee5d"))
    ack = json.loads(pinned(base / ACK / "ack-record/comparison.json",
        "fe84ee1959aa6d8b7ecac5dca2410ee6a5086da89b9bafb8e92a771346bc64ac"))
    points = json.loads(pinned(base / "RE-002-node115-elf-json-struct-readers/records.json",
        "253aacb3cff54da31e05f422c3217e0e1c3a9c08bbf811c877301f5b3bc8f675"))
    require(old["target_sha256"] == ack["target_sha256"] == points["target_sha256"] == TARGET,
            "prior node")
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


    plt = 0x63f0a50
    jump = read(".plt",plt,6)
    got = plt+6+struct.unpack("<i",jump[2:])[0]
    require(jump[:2]==b"\xff\x25" and got==0x64ee178,"unwind GOT")
    s = parts[".rela.plt"]
    symbol, = [k>>32 for v,k,a in struct.iter_unpack("<QQq",read(".rela.plt",s["address"],s["size"]))
               if v==got and k&0xffffffff==7 and a==0]
    dyn = parts[".dynsym"]["address"]+symbol*24
    which = struct.unpack("<I",read(".dynsym",dyn,4))[0]
    require(read(".dynstr",parts[".dynstr"]["address"]+which,15)==b"_Unwind_Resume\0","unwind import")


    def target(v):
        return read(".text", v, frames[v] - v)

    for row in batch["bodies"] + [ack]:
        va = int(row["va"], 16)
        require(len(target(va)) == row["size"] and digest(target(va)) == row["target_body_sha256"],
                "preceding ack model")
    for va in (0x1e73300, 0x3fdf7c0):
        row, = (q for q in points["records"] if q["start"] == va)
        require(row["title"] == "struct Point" and digest(target(va)) == row["sha256"], "Point reader")
    # The Range record reaches both the quantity and points readers from its sequence and map arms.
    for site, dst in ((0x1f890cf, 0x1e29610), (0x1f893a7, 0x1e29610),
                      (0x1f89117, 0x269d730), (0x1f891f3, 0x269d730),
                      (0x1596b72, 0x1596700), (0x1596bc5, 0x15961f0),
                      (0x1596c90, 0x1596700), (0x1596e7e, 0x15961f0)):
        require(call(site, 1) == dst and dst in frames, "record access")

    def helper(name, dest):
        body, links = methods[name]
        rec = dict(symbol=demangle(name), target=dest, source_size=len(body), target_size=len(target(dest)),
                   source_sha256=digest(body), target_sha256=digest(target(dest)), comparison=None)
        if len(body) == len(target(dest)):
            rec["comparison"] = compare(body, target(dest), fields(links))
        return rec

    code = bytearray()
    records = []
    for start, spec in CASES.items():
        label, size, count, lit, key, reader, keys, callers = spec
        vec = VECTOR.format(label)
        role = (OPTION if label == "Range" else
                vec + " as serde_core::de::Visitor>::visit_seq::<serde_json::de::SeqAccess<serde_json::read::StrRead>>")
        fn, = (t for t in methods if label in t and demangle(t) == role)
        body, links = methods[fn]
        rel = fields(links)
        require(len(body) == size == len(target(start)), "complete functions")
        require(all(k in (2, 4, 9) and a == -4 and body[p:p+4] == bytes(4) for p, k, a, _ in links),
                "unchanged RELA")
        symbols = {p: sym for p, _, _, sym in links}
        require(demangle(symbols[reader]) == OUTER + "::deserialize_struct::<<typed::" + label
                + " as serde_core::de::Deserialize>::deserialize::__Visitor>", "typed reader")
        obj, sym = data[symbols[lit]]
        require(obj.symbol_bytes(sym) == label.encode(), "compiler name")
        obj, sym = data[symbols[key]]
        layout = b"".join(struct.pack("<QQ", 0, len(k)) for k in keys)
        require(obj.symbol_bytes(sym) == layout and
                [(p, k, a, obj.symbol_bytes(t)) for p, k, a, t in obj.rels(sym[2])]
                == [(0, 1, 0, keys[0]), (16, 1, 0, keys[1])], "compiler keys")
        for caller, length, site in callers:
            require(caller <= site < frames[caller] - 4 and frames[caller] == caller + length
                    and call(site, 1) == start, "native caller")
        domain = sorted(v for v in frames if frames[v] == v + size)
        results = {v: compare(body, target(v), rel) for v in domain}
        hits = [v for v in domain if results[v]["relocation_qualified"]]
        require(len(domain) == count and hits == MATCHES[start], "all same-sized FDEs")
        observations = []
        for v in hits:
            dst = {p: address(v, p) for p in symbols}
            require(read(".rodata", dst[lit], len(label)) == label.encode(), "native name")
            table = dst[key]
            require(read(".data.rel.ro", table, 32) == layout, "table layout")
            key_addrs = [slots[table], slots[table + 16]]
            require([read(".rodata", a, len(k)) for k, a in zip(keys, key_addrs)] == keys,
                    "native keys")
            record = helper(symbols[reader], call(v, reader))
            methods_used = [record]
            if label in ("Point", "Range") and v == start:
                require(record["comparison"]["relocation_qualified"], "full typed record")
            else:
                require(record["comparison"] is None, "retain reader mismatch")
            if label == "Range":
                error = helper(symbols[354], call(v, 354))
                require(error["source_size"] == 207 and error["target_size"] == 71
                        and error["symbol"].endswith("::error"), "error mismatch")
                methods_used.append(error)
                loc = dst[384]
                zero, length, line, column = struct.unpack("<QQII", read(".data.rel.ro", loc, 24))
                require((zero, line, column) == (0, 570, 9)
                        and read(".rodata", slots[loc], length).endswith(b"/z_vendor/serde_json/src/read.rs")
                        and slots[dst[390]] == 0x1681da0, "reader increment")
                obj, sym = data[symbols[384]]
                require(struct.unpack("<II", obj.symbol_bytes(sym)[16:24]) == (597, 9),
                        "retain 1.0.154 site difference")
            else:
                look, grow, frees, resumes = ((140, 268, (328, 391, 458), (476, 497))
                                              if label == "BugAlertAck" else (109, 210, (275, 349), (357,)))
                require(all(slots[dst[p]] == 0x635de30 and symbols[p] == "_rjem_sdallocx" for p in frees)
                        and all(call(v, p) == plt and symbols[p] == "_Unwind_Resume" for p in resumes),
                        "allocator and unwind")
                methods_used.extend([helper(symbols[look], call(v, look)),
                                     helper(symbols[grow], slots[dst[grow]])])
                if label == "BugAlertAck":
                    require(call(v, 468) == call(v, 489) == 0x152c7a0 and symbols[468] == symbols[489],
                            "ack vector cleanup")
                    methods_used.append(helper(symbols[468], 0x152c7a0))
                require(all(h["comparison"]["relocation_qualified"] for h in methods_used[1:]),
                        "sequence helpers")
            observations.append(dict(site=v, destinations=dst, key_addresses=key_addrs,
                                     target_body_sha256=digest(target(v)), helpers=methods_used))
        if label != "Range":
            name, = (s for s in methods if label in s and "deserialize_seq" in s and
                     demangle(s) == OUTER + "::deserialize_seq::" + vec + ">")
            wrapper = helper(name, callers[0][0])
            if label == "BugAlertAck":
                require(wrapper["source_size"] == 608 and wrapper["target_size"] == 676, "batch mismatch")
            else:
                require(wrapper["comparison"]["relocation_qualified"], "points wrapper")
            observations[0]["caller_comparison"] = wrapper
        comp = results[start]
        record = dict(start=start, end=start+size, label=label, callers=callers,
                      keys=[k.decode() for k in keys], symbol=role, source_offset=len(code),
                      source_body_sha256=digest(body), target_body_sha256=digest(target(start)),
                      relocations=rel, comparison=comp, observations=observations,
                      domain=domain, scores=[[r["raw_equal_bytes"], len(r["non_relocation_difference_offsets"])]
                                             for r in results.values()])
        if start in PRIOR:
            index, difference = PRIOR[start]
            prev = old["records"][index]
            off = prev["source_offset"]
            previous = prior[off:off+size]
            require(prev["start"] == start and prev["end"] == start+size and prev["relocations"] == rel
                    and prev["dependency"] == "vendored-crates" and prev["component"] == "foundation"
                    and prev["crate"] == "serde_core" and prev["id"] == f"node115-i3929-hse-{start:x}"
                    and prev["source_body_sha256"] == digest(previous)
                    and prev["target_body_sha256"] == digest(target(start)), "HSE owner")
            before = compare(previous, target(start), rel)
            require(not before["relocation_qualified"] and not prev["relocation_qualified"]
                    and before["raw_equal_bytes"] == prev["raw_equal_bytes"] == comp["raw_equal_bytes"] - 1
                    and before["non_relocation_difference_offsets"] == [difference]
                    and previous[difference] == 4 and body[difference] == len(label), "negative HSE")
            record.update(id=prev["id"], previous_index=index, previous_comparison=before,
                          previous_sha256=digest(previous))
        else:
            record.update(id=f"node115-serde-point-visitor-{start:x}")
        occupied = {p+j for p in symbols for j in range(4)}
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
        print(hex(start), role, comp["raw_equal_bytes"], "/", size, "raw,", len(rel), "fields",
              len(hits), "literal matches from", count, "FDEs")
        records.append(record)
        code.extend(body)
    require(sum(r["comparison"]["raw_equal_bytes"] for r in records) == 1156
            and sum(r["comparison"]["equal_non_relocation_bytes"] for r in records) == 1152,
            "fixed comparison totals")
    print("Unplaced fields 26. Literal mutations rejected 1152. Omitted operands rejected 26.")
    print("26 changed destinations detected. Rejected 6 shifted starts.")
    print("Uncredited witnesses 0x1f88db0 and 0x1e73300. Secondary hits 0x4516320 and 0x38b0160 excluded.")
    report = dict(target_sha256=TARGET, source_sha256=digest(code), records=records)
    return {"comparison.json": (json.dumps(report, separators=(",", ":")) + "\n").encode(),
            "bodies.bin": bytes(code)}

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

