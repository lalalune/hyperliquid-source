"""RE-001 #3929, static recursive and row cleanup in node #115."""
import argparse
import csv
from io import BytesIO
import json
import os
from pathlib import Path
import runpy
import struct
import subprocess
import tempfile

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
SUPPORT = HERE.parent / "RE-001-node115-book-entry-visitors/census.py"
lib = runpy.run_path(str(SUPPORT))
sha, check, destination, incoming, twins, unwind, compare, frames_of, reject = (
    lib[k] for k in "sha check destination incoming twins unwind compare eh_frame_records rejected".split())
DIGEST = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"

WINDOW_PREFIX = "node115-recursive-row-drops-"
HARNESS = lib["HARNESS"]
CARGO = lib["CARGO"] + " -p tikv-jemallocator"
BUILD = ("rustc +1.95.0 --edition=2024 -O -Ccodegen-units=16 -Coverflow-checks=yes "
         "-Clto=thin -Clinker=true -Csave-temps")
VEC, OUTER, ROWS = 0x141aa00, 0x141bf00, 0x2329980
ROW, OWNER, TREE = 0x2310630, 0x2314b30, 0x24722c0
FREE, RESUME, PANIC = 0x64df4a0, 0x63f0a50, 0x64df4c0
SITES = {
    VEC: [0x141a7e0, 0x141a806, 0x141a887, 0x141aa51, 0x141aae4, 0x141bf61, 0x141bff4],
    OUTER: [0x141a873],
    ROWS: [0x2314b37, 0x29f0a36, 0x2ac8c17, 0x2ca9f47, 0x2cab967],
}
SLOTS = {
    VEC: [VEC, FREE, FREE, RESUME, VEC, PANIC],
    OUTER: [VEC, FREE, FREE, RESUME, VEC, PANIC],
    ROWS: [FREE, TREE, TREE, TREE, PANIC, ROW, RESUME, PANIC],
    ROW: [FREE, FREE, TREE, TREE, TREE, RESUME, PANIC],
    OWNER: [ROWS, FREE, FREE, RESUME],
}
NAMES = {VEC: "Vec$LT$probe..Entry", OUTER: "probe..Outer", ROWS: "alloc..vec..Vec$LT$T",
         ROW: "probe..Row", OWNER: "Vec$LT$probe..Row", TREE: "BTreeMap",
         FREE: "_rjem_sdallocx", RESUME: "_Unwind_Resume", PANIC: "panic_in_cleanup"}
LABELS = {VEC: "core::ptr::drop_in_place<Vec<Entry>> recursive 48-byte entries",
          OUTER: "core::ptr::drop_in_place<Outer> tagged recursive vector",
          ROWS: "alloc::vec::Vec<Row>::drop 112-byte rows with paired trees"}


def build(deps):
    jem, = deps.glob("libtikv_jemallocator-*.rlib")
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as out:
        subprocess.run(BUILD.split()+["-L", f"dependency={deps}", "--extern", f"tikv_jemallocator={jem}",
                       "probe.rs", "--out-dir", out], cwd=HERE, check=True)
        return {p.name: p.read_bytes() for p in Path(out).glob("probe.probe.*.rcgu.o")}


def analyze(data, objects):
    _, frames = frames_of(data)
    index = {f["start"]: f for f in frames}
    node = ELFFile(BytesIO(data))
    text = node.get_section_by_name(".text")
    base, code = text["sh_addr"], text.data()

    def read(a, n):
        i, = node.address_offsets(a)
        return data[i:i+n]

    dyn = {a: v for a, k, v in struct.iter_unpack("<QQq", node.get_section_by_name(".rela.dyn").data())
           if k == 8}
    plt = {a: node.get_section_by_name(".dynsym").get_symbol(k >> 32).name
           for a, k, v in struct.iter_unpack("<QQq", node.get_section_by_name(".rela.plt").data())}
    check(dyn[FREE] == 0x635de30 and dyn[PANIC] == 0x1680cab and read(RESUME, 2) == b"\xff\x25" and
          plt[lib["common"]["rel32"](read(RESUME, 6), RESUME, 2)] == "_Unwind_Resume", "panic or resume")

    with lib["LEDGER"].open() as f:
        eligible = {int(r["start_va"], 16): int(r["end_va"], 16)
                    for r in csv.DictReader(f, delimiter="\t") if not r["same_neighbour_attribution_inference"]}
    functions = {}
    for obj in objects.values():
        elf = ELFFile(BytesIO(obj))
        tab = elf.get_section_by_name(".symtab")
        for sym in tab.iter_symbols():
            if sym["st_info"]["type"] != "STT_FUNC" or "drop" not in sym.name:
                continue
            for a in [*SLOTS, TREE]:
                if a in (VEC, ROW) and ".llvm." not in sym.name:
                    continue  # Select the copies referenced by the outer drops.
                if NAMES[a] in sym.name and index[a]["end"] - a == sym["st_size"]:
                    check(a not in functions, "duplicate object symbol")
                    functions[a] = (elf, sym)
    check(functions.keys() == SLOTS.keys() | {TREE}, "missing symbol")
    blob, records, helpers = b"", [], []
    for a, slots in SLOTS.items():
        elf, sym = functions[a]
        frame = index[a]
        tab = elf.get_section_by_name(".symtab")
        sec = elf.get_section(sym["st_shndx"])
        body = sec.data()
        check(len(body) == sym["st_size"] and sym["st_value"] == 0, "compiler extent")
        masks, labels = [], []
        table = elf.get_section_by_name(".rela"+sec.name)
        for r, slot in zip(table.iter_relocations(), slots, strict=True):
            off = r["r_offset"]
            ref = tab.get_symbol(r["r_info_sym"])
            label = ref.name or elf.get_section(ref["st_shndx"]).name
            kind = 9 if slot in (FREE, PANIC) else 4
            check(r["r_info_type"] == kind and r["r_addend"] == -4 and NAMES[slot] in label and
                  body[off:off+4] == bytes(4), "unexpected compiler field")
            if slot in functions:
                check(label == functions[slot][1].name, "wrong helper symbol")
            masks.append(dict(offset=off, width=4, kind=kind, addend=-4))
            labels.append(label)
        copies = twins(code, base, body, masks, frames)
        calls = []
        if a in SITES:
            check({r["start"] for r in copies if r["slots"] == slots} == {a}, "unexpected twins")
            check(eligible[a] == frame["end"], "S3 extent")
            calls = incoming(code, base, a, frames)
            check([r["site"] for r in calls] == SITES[a], "caller")
        raw = read(a, len(body))
        metrics = compare(body, raw, masks)
        check(metrics["relocation_qualified"], "mismatch")
        reject(compare, body[:-1], raw, masks)
        for i in range(len(body)):
            if any(m["offset"] <= i < m["offset"]+4 for m in masks):
                continue
            bad = bytearray(raw)
            bad[i] ^= 1
            check(not compare(body, bad, masks)["relocation_qualified"], "mutation accepted")
        for mask, slot in zip(masks, slots, strict=True):
            off = mask["offset"]
            destination(raw, a, off, slot)
            bad = bytearray(raw)
            bad[off] ^= 1
            reject(destination, bad, a, off, slot)
        metadata = unwind(elf, sym, frame, data)
        damage = bytearray(data)
        for off in (frame["lsda"], frame["fde"]+21):
            damage[off] ^= 1
            reject(unwind, elf, sym, frame, damage)
            damage[off] ^= 1

        result = dict(**frame, **metadata, **metrics, callers=calls, matching_shapes=copies,
                      relocations=masks, symbols=labels, destinations=slots, symbol=sym.name,
                      target_body_sha256=sha(raw), source_body_sha256=sha(body), source_offset=len(blob))
        (records if a in SITES else helpers).append(result)
        blob += body

    elf, sym = functions[TREE]
    sec = elf.get_section(sym["st_shndx"])
    fields = [dict(offset=r["r_offset"], width=4, kind=r["r_info_type"], addend=r["r_addend"])
              for r in elf.get_section_by_name(".rela"+sec.name).iter_relocations()]
    tree = compare(sec.data(), read(TREE, sym["st_size"]), fields)
    check(len(tree["non_relocation_difference_offsets"]) == 14, "tree negative")
    tree.update(start=TREE, symbol=sym.name, relocations=fields, source_offset=len(blob))
    return dict(records=records, helpers=helpers, tree_negative=tree, panic=dyn[PANIC],
                free=dyn[FREE], resume_plt="_Unwind_Resume"), blob + sec.data()


def build_delta(records, bodies_sha, census_sha):
    base = HERE.relative_to(ROOT)
    code, evidence = [str(base / f) for f in ("bodies.bin", "census.json")]
    windows = []
    for i, r in enumerate(records):
        check(r["relocation_qualified"], "unqualified")
        windows.append(dict(id=WINDOW_PREFIX + format(r["start"], "x"),
                            label=LABELS[r["start"]],
                            component="foundation", dependency="rust-alloc" if r["start"] == ROWS else "rust-core", target="node115",
                            start=r["start"], end=r["end"], target_body_sha256=r["target_body_sha256"],
                            source=dict(path=code, offset=r["source_offset"], length=r["bytes"],
                                        encoding="binary", body_sha256=r["source_body_sha256"]),
                            source_kind="Rust standard library drop glue over layout representatives",
                            boundary_basis="Complete #115 FDE and rustc STT_FUNC with corresponding CFI",
                            evidence=evidence, relocations=dict(path=evidence, pointer=["records", i, "relocations"])))
    return dict(windows=windows, evidence_sha256={code: bodies_sha, evidence: census_sha})


def register_drops():
    from register_census_delta import register
    root = ROOT / "research/byte-windows.json"

    register(HERE)
    reg = json.loads(root.read_bytes())
    rows = reg["windows"][-len(SITES):]
    check([w["id"] for w in rows] == [WINDOW_PREFIX + format(a, "x") for a in SITES], "registration")
    del reg["windows"][-len(SITES):]
    for dep in ("rust-core", "rust-alloc"):
        shard = ROOT / f"research/byte-windows/dep-{dep}-02.json"
        check(str(shard.relative_to(ROOT)) in reg["shards"], "missing shard")
        doc = json.loads(shard.read_bytes())
        doc["windows"].extend(r for r in rows if r["dependency"] == dep)
        shard.write_text(json.dumps(doc, separators=(",", ":")) + "\n")
    root.write_text(json.dumps(reg, separators=(",", ":")) + "\n")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--generate", action="store_true")
    parser.add_argument("--register", action="store_true")
    parser.add_argument("--target-dir", type=Path, default=ROOT/"work/recursive-row-deps")
    args = parser.parse_args()
    data = (ROOT/"artifacts/node/115/hl-node").read_bytes()
    check(sha(data) == DIGEST, "wrong target")
    version = subprocess.check_output(["rustc", "+1.95.0", "-Vv"], text=True)
    check("59807616e1fa2540724bfbac14d7976d7e4a3860" in version, "wrong compiler")

    out = args.target_dir.resolve()
    subprocess.run(CARGO.split() + ["--target-dir", out], cwd=HARNESS,
                   env=dict(os.environ, RUSTFLAGS=lib["FLAGS"]), check=True)
    objects = build(out/"release/deps")
    check(objects == build(out/"release/deps"), "different objects")
    doc, blob = analyze(data, objects)
    files = [HERE/"probe.rs", SUPPORT, lib["HELPERS"], HARNESS/"Cargo.lock", HARNESS/"Cargo.toml"]
    doc.update(target_sha256=DIGEST, compiler=version, rustc=BUILD, cargo=CARGO, rustflags=lib["FLAGS"],
               builds=2, object_sha256={k: sha(v) for k, v in sorted(objects.items())},
               inputs={str(p.relative_to(ROOT)): sha(p.read_bytes()) for p in files})
    for name, payload in (("bodies.bin", blob), ("census.json", (json.dumps(doc, indent=2)+"\n").encode())):
        if args.generate:
            (HERE/name).write_bytes(payload)
        check((HERE/name).read_bytes() == payload, "stale "+name)
    print("RE-001 #3929 #115", DIGEST, flush=True)

    print("two identical sets of probe objects", flush=True)
    for r in doc["records"] + doc["helpers"]:
        print(hex(r["start"]), r["raw_equal_bytes"], "/", r["bytes"], "raw equal,",
              len(r["relocations"]), "fields, no other differences", flush=True)
    print("tree negative", hex(TREE), doc["tree_negative"]["non_relocation_difference_offsets"], flush=True)
    print("passed one-bit changes, redirects, truncation, CFI and LSDA controls", flush=True)
    if args.register:
        register_drops()
