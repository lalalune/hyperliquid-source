"""Compare unplaced BTreeMap compiler outputs against complete node #115 FDEs."""
import argparse
from hashlib import sha256
from io import BytesIO
import json
from pathlib import Path
import subprocess
import struct
import sys

from elftools.elf.elffile import ELFFile

PACKET = Path(__file__).resolve().parent
ROOT = PACKET.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from byte_progress import compare
from fde_extents import fde_extents

TARGET = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
HSE = "RE-002-i3929-harness-same-extent-wave3"
VOTE = "RE-001-node115-alt-vote-ordering"
MAP = "RE-001-node115-alt-vote-maps"
BUILD = "RE-002-node115-thinlto-wave2-census/w2b"
INPUTS = {
    HSE+"/bodies.bin": "49bde577b926c9d01e93618c215151f39ba18bcd38e27ac061eb4397ed72f2ed",
    HSE+"/census.json": "9fd00a10d71ca2d9bfe4a0589d8fe7b19645be98e2ba803675f660a895699ae8",
    VOTE+"/src/action.rs": "a5525529b415c4182ff24a71353b2f5edeaf72fe79087fc6489f5f08e811624a",
    VOTE+"/base-types/src/lib.rs": "8a541c9dc5571f3b70100623dd7f6f94319e914b5225b792e1a878cf23a316e0",
    MAP+"/src/l1_map.rs": "2e3ddcfc915a4f454d9f7516cffdef00e6d55ddebeadc8226566afde6204ca65",
    BUILD+"/Cargo.toml": "b4b68e2e594ee88e14e7775ddcabcc2fd83d64fa45f8d6e5d47570de6b944463",
    BUILD+"/Cargo.lock": "43169298e1e24882dc36e5a5bb11e35e3026334ada8122cd64d75defeba3b3d7",
    BUILD+"/src/main.rs": "0d08822f213a6c1e7043fc16a1088b0b0f5e9921ea8ef3966e1a004aea4c0728",
}
PROBES = {
    "rows.rs": "d06190c1318d65cb17ba4c63bd5f39788e45a93028866f97f4cc96605f0eba7b",
    "main.rs": "1d381cc1f305a99bc64e3262ea9ae411342879785a067c0913c39e13cd3c713e",
}
ALLOC = "90359a4fcd99fa341c78e50a90a50ce3c261e28b52e321eb7ebe7daad49bda58"
PRIOR = {
    0x23a31a0, 0x38914c0, 0x3883ca0, 0x239e9f0, 0x3893270, 0x23a69c0, 0x23ac460,
    0x239f980, 0x388d160, 0x23a3b10, 0x23a3010, 0x388bf90, 0x38842b0, 0x23a20c0,
    0x23ba1e0, 0x23a5e70, 0x23b9d30, 0x387d760, 0x3885e90, 0x23a8190, 0x38818e0,
    0x23afb20, 0x3887f40, 0x23a2d00, 0x3885680, 0x23aaa10, 0x387ba10, 0x388f310,
    0x23b3bb0, 0x23a1a30, 0x3891810, 0x23b1c90, 0x23b8000, 0x388c450,
}
NEW = {
    0x51679e0, 0x5161fd0, 0x5168170, 0x5154b00, 0x5157680, 0x515b2d0, 0x515d960,
    0x5165470, 0x5161180, 0x5167fd0, 0x5162470, 0x5166bc0,
}
EXCLUDED = {
    0x5164c70, 0x5158d40, 0x5153700, 0x51634b0, 0x515e450,
    0x23a6840, 0x387a980, 0x5161ca0, 0x23b2350, 0x388b130, 0x5155690, 0x3888dc0,
}
FIELDS = ("14spec_from_iter", "_rjem_malloc", "9bulk_push", "_rjem_sdallocx",
          "25insertion_sort_shift_left", "18handle_alloc_error", "14driftsort_main")


def digest(data):
    return sha256(data).hexdigest()


def require(ok, message):
    if not ok:
        raise ValueError(message)


def compiler(deps, out, prior):
    alloc = deps/"libtikv_jemallocator-cec447e67985f2de.rlib"
    require(digest(alloc.read_bytes()) == ALLOC, "Wave 2 allocator")
    out.mkdir(parents=True, exist_ok=False)
    flags = ["rustc", "+1.95.0", "--edition=2024", "-Copt-level=3", "-Coverflow-checks=yes",
             "-Ccodegen-units=16", "-Csymbol-mangling-version=v0", "-L", "dependency="+str(deps),
             "--out-dir", str(out)]
    for name in (VOTE+"/src/action.rs", VOTE+"/base-types/src/lib.rs", MAP+"/src/l1_map.rs"):
        (out/Path(name).name).write_bytes(prior[name])
    for name in PROBES:
        (out/name).write_bytes((PACKET/name).read_bytes())
    subprocess.run(flags+["--crate-name", "base_types", "--crate-type=lib", "-Clinker-plugin-lto",
                          "lib.rs"], cwd=out, check=True)
    subprocess.run(flags+["--crate-name", "node115_tree", "--crate-type=lib", "-Clinker-plugin-lto",
                          "--extern", "base_types="+str(out/"libbase_types.rlib"),
                          "--extern", "tikv_jemallocator="+str(alloc), "rows.rs"], cwd=out, check=True)
    subprocess.run(flags+["-L", "dependency="+str(out), "--crate-name", "node115_bin", "-Clto=thin",
                          "-Csave-temps", "--extern", "node115_tree="+str(out/"libnode115_tree.rlib"),
                          "main.rs"], cwd=out, check=True)
    methods = []
    for path in sorted(out.glob("node115_bin.node115_*.rcgu.o")):
        obj = ELFFile(BytesIO(path.read_bytes()))
        require(obj["e_type"] == "ET_REL" and obj["e_machine"] == "EM_X86_64", "compiler object")
        table = obj.get_section_by_name(".symtab")
        for sym in table.iter_symbols():
            if sym["st_info"]["type"] != "STT_FUNC" or not sym.name.startswith("_RINvXs1o_NtNtNt"):
                continue
            if "8BTreeMap" not in sym.name or "9from_iter" not in sym.name:
                continue
            idx = sym["st_shndx"]
            sec = obj.get_section(idx)
            code = sec.data()
            require(not sym["st_value"] and sym["st_size"] == len(code) and sec["sh_flags"] & 4,
                    "complete compiler function")
            rel, = [r for r in obj.iter_sections() if r["sh_type"] in ("SHT_RELA", "SHT_REL")
                    and r["sh_info"] == idx]
            fields, symbols = [], []
            for r in rel.iter_relocations():
                fn = table.get_symbol(r["r_info_sym"])
                symbols.append(fn.name or obj.get_section(fn["st_shndx"]).name)
                j = r["r_offset"]
                require(r["r_addend"] == -4 and code[j:j+4] == bytes(4), "unplaced call field")
                fields.append(dict(offset=j, width=4, kind=r["r_info_type"], addend=-4))
            require(len(fields) in (9, 12, 15) and all(r["kind"] in (4, 9) for r in fields), "field kinds")
            exc = obj.get_section_by_name(".gcc_except_table."+sym.name).data()
            methods.append((code, dict(member=path.name, symbol=sym.name, bytes=len(code),
                                       sha256=digest(code), relocations=fields,
                                       symbols=symbols, exception_table=exc.hex())))
    require(len(methods) == 33, "collection probe count")
    return sorted(methods, key=lambda m: m[1]["symbol"])


def references(native, v, source, frames, got, plt):
    fields, symbols = source["relocations"], source["symbols"]
    kinds = [4, 9, 4, 9, 4, 9, 9]
    if len(fields) == 12:
        roles = FIELDS+("13drop_in_place", "16panic_in_cleanup", "13drop_in_place",
                       "_Unwind_Resume", "16panic_in_cleanup")
        kinds += [4, 9, 4, 4, 9]
    elif "_rjem_sdallocx" in symbols[7]:
        roles = FIELDS+("_rjem_sdallocx", "_Unwind_Resume")
        kinds += [9, 4]
    else:
        roles = FIELDS+("13drop_in_place", "_Unwind_Resume")
        kinds += [4, 4]
    if v == 0x3888dc0 and v in EXCLUDED:
        roles = roles[:4]+("11insert_tail",)+roles[5:]
    require([r["kind"] for r in fields] == kinds and all(role in sym for role, sym in zip(roles, symbols)),
            "call encodings or identities "+hex(v))
    references = []
    for role, field in zip(roles, fields):
        j = field["offset"]
        q = v+j+4+struct.unpack_from("<i", native, j)[0]
        if field["kind"] == 4:
            require(native[j-1] == 0xe8, "direct call")
            destination = q
            slot = None
        else:
            require(native[j-2:j] == b"\xff\x15" and q in got, "indirect call")
            destination = got[q]
            slot = q
        if role == "_Unwind_Resume":
            require(plt["sh_addr"] <= destination < plt["sh_addr"]+plt["sh_size"], "unwind PLT")
        else:
            require(destination in frames, "FDE destination")
        references.append(dict(offset=j, role=role, slot=slot, destination=destination))
    if roles[7] == "_rjem_sdallocx":
        require(references[3]["slot"] == references[7]["slot"], "deallocation slot")
    if len(fields) == 12:
        require(references[7]["destination"] == references[9]["destination"] and
                references[8]["slot"] == references[11]["slot"], "paired drop and panic")
    return references


def results(args):
    for name, pin in PROBES.items():
        require(digest((PACKET/name).read_bytes()) == pin, "probe "+name)
    prior = {name: (args.prior/name).read_bytes() for name in INPUTS}
    require(all(digest(prior[p]) == pin for p, pin in INPUTS.items()), "earlier inputs")
    version = subprocess.check_output(["rustc", "+1.95.0", "-vV"], text=True)
    require("59807616e1fa2540724bfbac14d7976d7e4a3860" in version, "rustc")
    deps = args.target.resolve()/"x86_64-unknown-linux-gnu/release/deps"
    methods = compiler(deps, args.build.resolve(), prior)
    image = (ROOT/"artifacts/node/115/hl-node").read_bytes()
    hse = json.loads(prior[HSE+"/census.json"])
    require(digest(image) == hse["target_sha256"] == TARGET, "target")
    obj = ELFFile(BytesIO(image))
    text = obj.get_section_by_name(".text")
    base = text["sh_offset"]-text["sh_addr"]
    exc = obj.get_section_by_name(".gcc_except_table")
    lsda_base = exc["sh_offset"]-exc["sh_addr"]
    frames = {r["start"]: r for r in fde_extents(image)[1] if r["section"] == ".text"}
    got = {q: dest for q, info, dest in struct.iter_unpack("<QQq", obj.get_section_by_name(".rela.dyn").data())
           if info == 8}
    candidates = bytearray()
    for code, info in methods:
        info.update(offset=len(candidates))
        candidates.extend(code)

    winners, declined = {}, []
    for index, (code, source) in enumerate(methods):
        n, rels = len(code), source["relocations"]
        source.update(qualified=[], same_extent=0, selected_scores=[])
        for v, frame in sorted(frames.items()):
            if frame["end"] != v+n:
                continue
            source["same_extent"] += 1
            native = image[base+v:base+v+n]
            comp = compare(code, native, rels)
            if v in PRIOR | NEW:
                source["selected_scores"].append(dict(start=v, comparison=comp))
            if not comp["relocation_qualified"]:
                continue
            source["qualified"].append(v)
            table = bytes.fromhex(source["exception_table"])
            j = lsda_base+frame["lsda"]
            require(exc["sh_offset"] <= j <= exc["sh_offset"]+exc["sh_size"]-len(table), "LSDA range")
            if image[j:j+len(table)] != table:
                declined.append(dict(start=v, compiler_index=index, target=image[j:j+len(table)].hex()))
                continue
            winners.setdefault(v, []).append(index)
    require(winners.keys() == PRIOR | NEW | EXCLUDED, "all same-extent hits")
    require(len(declined) == 1 and declined[0]["start"] == 0x388c450 and
            "Ayj4_" in methods[declined[0]["compiler_index"]][1]["symbol"], "LSDA negative")
    blob, records, excluded = bytearray(), [], []
    for v, indices in sorted(winners.items()):
        code, source = methods[indices[0]]
        n, rels = len(code), source["relocations"]
        require(all(methods[i][0] == code and methods[i][1]["exception_table"] == source["exception_table"]
                    and methods[i][1]["relocations"] == rels for i in indices), "ambiguous compiler evidence")
        f = frames[v]
        native = image[base+v:base+v+n]
        comp = compare(code, native, rels)
        require(not comp["raw_equal"] and comp["relocation_qualified"] and comp["relocation_bytes"] == len(rels)*4,
                "qualified only")
        masks = {j for r in rels for j in range(r["offset"], r["offset"]+4)}
        for j in range(n):
            bad = bytearray(code)
            bad[j] ^= 1
            changed = compare(bytes(bad), native, rels)
            require(not changed["raw_equal"] and changed["relocation_qualified"] == (j in masks),
                    "byte control")
        for j in range(len(rels)):
            require(not compare(code, native, rels[:j]+rels[j+1:])["relocation_qualified"],
                    "deleted field control")
        row = dict(start=v, end=v+n, bytes=n, fde=f["fde"], lsda=f["lsda"], source_body_sha256=digest(code),
                   target_body_sha256=digest(native), compiler_indices=indices, comparison=comp, relocations=rels,
                   observed=references(native, v, source, frames, got, obj.get_section_by_name(".plt")))
        if v in EXCLUDED:
            excluded.append(row)
            continue
        if v in NEW:
            identifier = "node115-map-layouts-qualified-"+format(v, "x")
        else:
            (index, old), = [(j, r) for j, r in enumerate(hse["records"]) if r["start"] == v]
            k = old["source_offset"]
            archived = prior[HSE+"/bodies.bin"][k:k+n]
            previous = compare(archived, native, old["relocations"])
            require(digest(archived) == old["source_body_sha256"] and digest(native) == old["target_body_sha256"]
                    and not previous["relocation_qualified"] and previous["raw_equal_bytes"] == old["raw_equal_bytes"]
                    and previous["equal_non_relocation_bytes"] == old["equal_non_relocation_bytes"],
                    "prior negative")
            identifier = old["id"]
            row.update(prior_index=index, prior_source_sha256=digest(archived), previous=previous)
        row.update(id=identifier, dependency="rust-alloc", source_offset=len(blob))
        blob.extend(code)
        records.append(row)
    require(len(records) == 46 and len(blob) == 18249 and
            sum(len(r["relocations"]) for r in records) == 495, "extent or field count")
    report = dict(target_sha256=TARGET, inputs=INPUTS, probes=PROBES, allocator_sha256=ALLOC,
                  records=records, excluded=excluded, rejected_lsda=declined, candidates=[info for _, info in methods],
                  candidates_sha256=digest(candidates), bodies_sha256=digest(blob))
    return {"bodies.bin": bytes(blob), "candidates.bin": bytes(candidates),
            "records.json": (json.dumps(report, indent=2, sort_keys=True)+"\n").encode()}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("target", type=Path)
    parser.add_argument("build", type=Path)
    parser.add_argument("--prior", type=Path, default=PACKET.parent)
    parser.add_argument("--output-dir", type=Path)
    args = parser.parse_args()
    for name, data in results(args).items():
        if args.output_dir:
            (args.output_dir/name).write_bytes(data)
        else:
            require((PACKET/name).read_bytes() == data, "replay drift "+name)
        print(digest(data), name)
    print(TARGET, "46 FDEs 16269/16269 outside 495 unplaced fields, 34 prior negatives, 0 raw-equal windows")
