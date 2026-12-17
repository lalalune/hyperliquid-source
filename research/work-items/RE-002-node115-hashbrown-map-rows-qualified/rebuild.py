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
HSE = "RE-002-i3929-harness-same-extent-wave2"
BULK = "RE-001-node115-alt-l1map-bulk"
BUILD = "RE-002-node115-thinlto-wave2-census/w2b"
INPUTS = {
    HSE+"/bodies.bin": "b7016cd659bbbb8b289cef467e3db9b6a5942a1a4f49049626ec9adb711eb0f0",
    HSE+"/census.json": "41c6b3bb0ec561d5d4c9395350420bf18436a03c4da2e3fe5e96cbeee33c64c2",
    BULK+"/bodies.bin": "4178fbcb482225322e4b9534db20e64deecd03110eafe4a4e0ab1501da24ee9e",
    BULK+"/records.json": "ae6a027cc12f12a22912cb57cdd79f6586df66476431b2765d7a5a3526146d58",
    BUILD+"/Cargo.toml": "b4b68e2e594ee88e14e7775ddcabcc2fd83d64fa45f8d6e5d47570de6b944463",
    BUILD+"/Cargo.lock": "43169298e1e24882dc36e5a5bb11e35e3026334ada8122cd64d75defeba3b3d7",
    BUILD+"/src/main.rs": "0d08822f213a6c1e7043fc16a1088b0b0f5e9921ea8ef3966e1a004aea4c0728",
}
PROBES = {
    "rows.rs": "e73fb29438f0b67a7a052ae31d66e3024855f600508c185d8f359c7fdff6883a",
    "main.rs": "1d381cc1f305a99bc64e3262ea9ae411342879785a067c0913c39e13cd3c713e",
}
ALLOC = "90359a4fcd99fa341c78e50a90a50ce3c261e28b52e321eb7ebe7daad49bda58"
KEYS = {377: (0x23a9d10, 0x3886850, 0x516c960), 402: (0x23b6100, 0x3890020, 0x5160cb0)}
FIELDS = ("14spec_from_iter", "_rjem_malloc", "9bulk_push", "_rjem_sdallocx",
          "25insertion_sort_shift_left", "18handle_alloc_error", "14driftsort_main",
          "_rjem_sdallocx", "_Unwind_Resume")


def digest(data):
    return sha256(data).hexdigest()


def require(ok, message):
    if not ok:
        raise ValueError(message)


def compiler(deps, out, library):
    alloc = deps/"libtikv_jemallocator-cec447e67985f2de.rlib"
    require(digest(alloc.read_bytes()) == ALLOC, "Wave 2 allocator")
    out.mkdir(parents=True, exist_ok=False)
    flags = ["rustc", "+1.95.0", "--edition=2024", "-Copt-level=3", "-Coverflow-checks=yes",
             "-Ccodegen-units=16", "-Csymbol-mangling-version=v0", "-L", "dependency="+str(deps),
             "--out-dir", str(out)]
    opts = ["--cfg", "keep_library"] if library else []
    subprocess.run(flags+["--crate-name", "node115_tree", "--crate-type=lib", "-Clinker-plugin-lto",
                          "--extern", "tikv_jemallocator="+str(alloc)]+opts+["rows.rs"], cwd=PACKET, check=True)
    subprocess.run(flags+["--crate-name", "node115_bin", "-Clto=thin", "-Csave-temps", "--extern",
                          "node115_tree="+str(out/"libnode115_tree.rlib"), "main.rs"], cwd=PACKET, check=True)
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
            require(len(fields) == 9 and all(role in name for role, name in zip(FIELDS, symbols)),
                    "call identities")
            require([r["kind"] for r in fields] == [4, 9, 4, 9, 4, 9, 9 if library else 4, 9, 4],
                    "call encodings")
            exc = obj.get_section_by_name(".gcc_except_table."+sym.name).data()
            n = 377 if "Ahj14_" in sym.name else 402
            require(len(code) == n-int(not library), "compiler extent")
            methods.append((code, dict(member=path.name, symbol=sym.name, library=library, row_bytes=56 if n == 377 else 72,
                                       bytes=len(code), sha256=digest(code), relocations=fields,
                                       symbols=symbols, exception_table=exc.hex())))
    require(len(methods) == 4, "two projections of both row sizes")
    return sorted(methods, key=lambda m: m[1]["symbol"])


def references(native, v, fields, frames, got, plt):
    references = []
    for role, field in zip(FIELDS, fields):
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
    require(references[3]["slot"] == references[7]["slot"], "shared deallocation slot")
    return references


def results(args):
    for name, pin in PROBES.items():
        require(digest((PACKET/name).read_bytes()) == pin, "probe "+name)
    prior = {name: (args.prior/name).read_bytes() for name in INPUTS}
    require(all(digest(prior[p]) == pin for p, pin in INPUTS.items()), "earlier inputs")
    version = subprocess.check_output(["rustc", "+1.95.0", "-vV"], text=True)
    require("59807616e1fa2540724bfbac14d7976d7e4a3860" in version, "rustc")
    deps = args.target.resolve()/"x86_64-unknown-linux-gnu/release/deps"
    methods = [pair for mode in ("library", "inline") for pair in
               compiler(deps, args.build.resolve()/mode, mode == "library")]
    image = (ROOT/"artifacts/node/115/hl-node").read_bytes()
    hse = json.loads(prior[HSE+"/census.json"])
    bulk = json.loads(prior[BULK+"/records.json"])
    require(digest(image) == hse["target_sha256"] == bulk["target_sha256"] == TARGET, "target")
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
    blob, records, excluded = bytearray(), [], []
    for n, sites in KEYS.items():
        indices = [i for i, (code, info) in enumerate(methods) if len(code) == n]
        a, b = indices
        code, source = methods[a]
        require(code == methods[b][0] and all(source[k] == methods[b][1][k] for k in
                                             ("relocations", "exception_table")), "consistent layouts")
        rels = source["relocations"]
        hits = []
        for v, f in sorted(frames.items()):
            if f["end"] == v+n and compare(code, image[base+v:base+v+n], rels)["relocation_qualified"]:
                hits.append(v)
        require(tuple(hits) == sites, "all same-extent hits")
        for v in sites:
            f = frames[v]
            native = image[base+v:base+v+n]
            table = bytes.fromhex(source["exception_table"])
            offset = lsda_base+f["lsda"]
            require(exc["sh_offset"] <= offset <= exc["sh_offset"]+exc["sh_size"]-len(table)
                    and table == image[offset:offset+len(table)], "exception table")
            comp = compare(code, native, rels)
            require(not comp["raw_equal"] and comp["relocation_qualified"] and comp["relocation_bytes"] == 36,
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
                       observed=references(native, v, rels, frames, got, obj.get_section_by_name(".plt")))
            if v == 0x5160cb0:
                old, = [r for r in bulk["records"] if r["start"] == v]
                k = old["source_offset"]
                require(prior[BULK+"/bodies.bin"][k:k+n] == code and old["relocations"] == rels and
                        old["target_body_sha256"] == digest(native), "previously covered sibling")
                excluded.append(row)
                continue
            if v == 0x516c960:
                identifier = "node115-map-rows-qualified-516c960"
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
    require(len(records) == 5 and len(blob) == 1935, "extent count")
    report = dict(target_sha256=TARGET, inputs=INPUTS, probes=PROBES, allocator_sha256=ALLOC,
                  records=records, excluded=excluded, candidates=[info for _, info in methods],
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
    print(TARGET, "5 FDEs 1755/1755 outside 45 unplaced fields, 4 prior negatives, 0 raw-equal windows")
