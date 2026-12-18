"""Rebuild and check three Serde StakeDiscount vector readers on node #115."""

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
HSE = "RE-002-i3929-harness-same-extent-wave3"
PRIOR = {0x267b950: 120, 0x38a4d10: 219}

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
    # Independent Rust unit, deserialize_seq caller, label, key table, has_next, record.
    0x267b950: ("typed_first", 0x1e35890, 0x5f7093, 0x643b390, 0x1dbe700, 0x1ebee30),
    0x38a4d10: ("typed_second", 0x3fd1b10, 0x79d48f, 0x6468c00, 0x3f4cb30, 0x4027ad0),
    0x58cc2e0: ("typed_third", 0x525e280, 0x929ba4, 0x64aa348, 0x525ca70, 0x5266fc0),
}
KEYS = [b"boms", b"boms_staked", b"bps_of_max_supply_staked", b"discount"]
OUTER = "<&mut serde_json::de::Deserializer<serde_json::read::StrRead> as serde_core::de::Deserializer>"
VECTOR = "<<alloc::vec::Vec<_> as serde_core::de::Deserialize>::deserialize::VecVisitor<{}::StakeDiscount>"
LOOK = ("<serde_json::de::SeqAccess<_> as serde_core::de::SeqAccess>::"
        "next_element_seed::has_next_element::<serde_json::read::StrRead>")


def compiler(base, objects, crate):
    parser = runpy.run_path(str(base / "RE-001-node115-lock-name/rebuild.py"))
    methods, data, provenance = {}, {}, {}
    for path in sorted(objects.glob(f"discount_readers.{crate}.*.rcgu.o")):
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
                provenance[name] = dict(object=path.name, object_sha256=digest(path.read_bytes()),
                                        section_index=sec, mangled=name)
    return methods, data, provenance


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
    readers = json.loads(pinned(base / "RE-002-node115-elf-json-struct-readers/records.json",
        "253aacb3cff54da31e05f422c3217e0e1c3a9c08bbf811c877301f5b3bc8f675"))
    require(old["target_sha256"] == readers["target_sha256"] == TARGET,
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

    def helper(name, dest):
        body, links = methods[name]
        rec = dict(symbol=demangle(name), compiler=provenance[name], target=dest, source_size=len(body), target_size=len(target(dest)),
                   source_sha256=digest(body), target_sha256=digest(target(dest)), comparison=None)
        if len(body) == len(target(dest)):
            rec["comparison"] = compare(body, target(dest), fields(links))
        return rec

    code = bytearray()
    records = []
    for start, spec in CASES.items():
        crate, caller, name, table, look, reader = spec
        methods, data, provenance = compiler(base, objects, crate)
        vec = VECTOR.format(crate)
        role = vec + " as serde_core::de::Visitor>::visit_seq::<serde_json::de::SeqAccess<serde_json::read::StrRead>>"
        fn, = (s for s in methods if "StakeDiscount" in s and demangle(s) == role)
        outer, = (s for s in methods if "StakeDiscount" in s and "deserialize_seq" in s
                  and demangle(s) == OUTER + "::deserialize_seq::" + vec + ">")
        size = 352
        body, links = methods[fn]
        rel = fields(links)
        require(len(body) == size == len(target(start)), "complete functions")
        require(all(k in (2, 4, 9) and a == -4 and body[p:p+4] == bytes(4) for p, k, a, _ in links),
                "unchanged RELA")
        symbols = {p: sym for p, _, _, sym in links}
        require(demangle(symbols[176]) == OUTER + "::deserialize_struct::<<" + crate +
                "::StakeDiscount as serde_core::de::Deserialize>::deserialize::__Visitor>", "typed reader")
        require(demangle(symbols[132]) == LOOK and demangle(symbols[75]) ==
                f"<alloc::raw_vec::RawVec<{crate}::StakeDiscount>>::grow_one", "typed helpers")
        require((194, 4, -4, fn) in methods[outer][1] and call(caller, 194) == start, "caller")
        obj, sym = data[symbols[61]]
        require(obj.symbol_bytes(sym) == read(".rodata", name, 13) == b"StakeDiscount", "name")
        obj, sym = data[symbols[68]]
        layout = b"".join(struct.pack("<QQ", 0, len(k)) for k in KEYS)
        require(obj.symbol_bytes(sym) == layout == read(".data.rel.ro", table, 64) and
                sorted((p, k, a, obj.symbol_bytes(t)) for p, k, a, t in obj.rels(sym[2]))
                == [(16*i, 1, 0, key) for i, key in enumerate(KEYS)], "compiler key table")
        key_addrs = [slots[table + 16*i] for i in range(4)]
        require([read(".rodata", a, len(k)) for k, a in zip(KEYS, key_addrs)] == KEYS, "native keys")
        destinations = {p: address(start, p) for p in symbols}
        require(destinations == {61: name, 68: table, 75: 0x64e6070, 132: look, 176: reader,
                                 268: 0x64df4a0, 340: 0x64df4a0, 348: plt}, "native references")
        require(slots[destinations[75]] == 0x43bbbf0 and slots[destinations[268]] == 0x635de30 and
                symbols[268] == symbols[340] == "_rjem_sdallocx" and
                symbols[348] == "_Unwind_Resume" and call(start, 348) == plt, "allocator and unwind")
        row, = [r for r in readers["records"] if r["start"] == reader]
        require(row["title"] == "struct StakeDiscount" and digest(target(reader)) == row["sha256"],
                "native record")
        helpers = [helper(outer, caller), helper(symbols[132], call(start, 132)),
                   helper(symbols[176], call(start, 176)), helper(symbols[75], slots[destinations[75]])]
        require(all(h["comparison"] and h["comparison"]["relocation_qualified"] for h in helpers),
                "independent callers, lookahead, record, vector growth")
        # Test every other region. Interchanging the first and third leaves both witnesses
        # indistinguishable on literals. The by-value drop context differs in both witnesses.
        alternatives = []
        for other, (other_crate, peer, _, _, _, callee) in CASES.items():
            if start == other:
                continue
            wrong = (crate == "typed_second") != (other_crate == "typed_second")
            peers = [helper(outer, peer), helper(symbols[176], callee)]
            require(all((h["comparison"] is None) if wrong else h["comparison"]["relocation_qualified"]
                        for h in peers), "crossed region controls")
            alternatives.append(dict(start=other, compatible_literals=not wrong, helpers=peers))

        domain = sorted(v for v in frames if frames[v] == v + size)
        results = {v: compare(body, target(v), rel) for v in domain}
        hits = [v for v in domain if results[v]["relocation_qualified"]]
        count = 107
        require(len(domain) == count and hits == list(CASES), "all same-sized FDEs")
        comp = results[start]
        record = dict(start=start, end=start+size, symbol=role, compiler=provenance[fn],
                      keys=[k.decode() for k in KEYS], key_addresses=key_addrs,
                      destinations=destinations, helpers=helpers, other_regions=alternatives,
                      source_offset=len(code), source_body_sha256=digest(body),
                      target_body_sha256=digest(target(start)), relocations=rel, comparison=comp,
                      domain=domain, scores=[[r["raw_equal_bytes"], len(r["non_relocation_difference_offsets"])]
                                             for r in results.values()])
        if start in PRIOR:
            index = PRIOR[start]
            prev = old["records"][index]
            off = prev["source_offset"]
            previous = prior[off:off+size]
            require(prev["start"] == start and prev["end"] == start+size and prev["relocations"] == rel
                    and prev["dependency"] == "vendored-crates" and prev["component"] == "foundation"
                    and prev["crate"] == "serde_core" and prev["id"] == f"node115-i3929-hse3-{start:x}"
                    and prev["source_body_sha256"] == digest(previous)
                    and prev["target_body_sha256"] == digest(target(start)), "HSE owner")
            before = compare(previous, target(start), rel)
            require(not before["relocation_qualified"] and not prev["relocation_qualified"]
                    and before["raw_equal_bytes"] == prev["raw_equal_bytes"] == comp["raw_equal_bytes"] - 2
                    and before["non_relocation_difference_offsets"] == [156, 162]
                    and (previous[156], previous[162]) == (6, 2)
                    and (body[156], body[162]) == (13, 4), "negative HSE3")
            record.update(id=prev["id"], previous_index=index, previous_comparison=before,
                          previous_sha256=digest(previous))
        else:
            record.update(id=f"node115-serde-stake-discount-{start:x}")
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
    require(all(len({r["compiler"][k] for r in records}) == 3
                for k in ("object", "object_sha256", "mangled")), "distinct compiler units")
    require(sum(r["comparison"]["raw_equal_bytes"] for r in records) == 967
            and sum(r["comparison"]["equal_non_relocation_bytes"] for r in records) == 960,
            "fixed comparison totals")
    print("Unplaced fields 24. Literal mutations rejected 960. Omitted operands rejected 24.")
    print("24 changed destinations detected. Rejected 6 shifted starts.")
    print("Distinct compiler objects 3. Outside RELA, 12/12 support functions agree.")
    print("Four cross-region controls reject both witnesses. Two remain symmetric. No helper credit.")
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
