"""RE-001 #3929, static consensus pair iterator cleanup in node #115."""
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

WINDOW_PREFIX = "node115-consensus-pair-iter-"
HARNESS = lib["HARNESS"]
CARGO = lib["CARGO"] + " -p tikv-jemallocator"

BUILD = "rustc +1.95.0 --edition=2021 -O -Ccodegen-units=16 -Coverflow-checks=yes"
LIB = "-Clinker-plugin-lto -Cembed-bitcode=yes --crate-type=rlib"
BIN = "-Clto=thin -Clinker=true -Csave-temps"
VIEWS = HERE.parent / "RE-008-node115-consensus-writer-depth/cleanup.rs"
ITER, PAIR, FIRST, SECOND, CHILD = 0x2827540, 0x27816e0, 0x5a8d7c0, 0x5a8b3e0, 0x5a8e7c0
PARENT, OPTIONAL, QC, MAYBE_QC, TIMEOUT = 0x5a4fc50, 0x5a59df0, 0x5a4c300, 0x5a54600, 0x5a4c3b0
A, B, C = 0x64e4f98, 0x64e4fa0, 0x64e4cb8
FREE, RESUME, PANIC = 0x64df4a0, 0x63f0a50, 0x64df4c0
NEXT, MAP, ROWS = 0x51dda90, 0x524e570, 0x5a44710
GOT = {A: FIRST, B: SECOND, C: CHILD, FREE: 0x635de30, PANIC: 0x1680cab}
SITES = {ITER: [0x23174e9, 0x231751b]}
SLOTS = {
    ITER: [A, B, FREE, B, PANIC, PAIR, FREE, RESUME, PANIC],
    PAIR: [A, B, B, RESUME, PANIC],
    FIRST: [FREE, PARENT, OPTIONAL, FREE, OPTIONAL, FREE, RESUME, PANIC],
    SECOND: [C, FREE, FREE],
    CHILD: [FREE, FREE],
    PARENT: [TIMEOUT, FREE, NEXT, NEXT, MAYBE_QC, RESUME, PANIC],
    OPTIONAL: [FREE, PARENT, FREE, NEXT, QC, RESUME, PANIC],
    QC: [FREE, NEXT],
    MAYBE_QC: [FREE, NEXT],
    TIMEOUT: [FREE, NEXT, MAP, FREE, ROWS, RESUME, PANIC],
    ROWS: [MAP, FREE],
}
NAMES = {ITER: "alloc..vec..into_iter..IntoIter", PAIR: "Arc$LT$carrier..views..Envelope",
         FIRST: "drop_slow", SECOND: "drop_slow", CHILD: "drop_slow",
         PARENT: "carrier..views..Parent", OPTIONAL: "views..Block$C$carrier..views..Qc",
         QC: "drop_in_place$LT$carrier..views..Qc", MAYBE_QC: "Option$LT$carrier..views..Qc",
         TIMEOUT: "drop_in_place$LT$carrier..views..Timeout", NEXT: "dying_next",
         MAP: "BTreeMap", ROWS: "views..Rows", FREE: "_rjem_sdallocx",
         RESUME: "_Unwind_Resume", PANIC: "panic_in_cleanup"}


def build(deps):
    jem, = deps.glob("libtikv_jemallocator-*.rlib")
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as out:
        args = BUILD.split()+["-L", f"dependency={deps}", "--extern", f"tikv_jemallocator={jem}",
                              "--out-dir", out]
        subprocess.run(args + LIB.split() + ["carrier.rs"], cwd=HERE, check=True)
        subprocess.run(args + BIN.split() + ["--extern", f"carrier={out}/libcarrier.rlib", "probe.rs"],
                       cwd=HERE, check=True)
        return {p.name: p.read_bytes() for crate in ("carrier", "probe")
                for p in Path(out).glob(f"probe.{crate}.*.rcgu.o")}


def frames_match(elf, sym, frame, data):
    if frame["lsda"] is not None:
        return unwind(elf, sym, frame, data)
    tab = elf.get_section_by_name(".symtab")
    off, = [r["r_offset"] for r in elf.get_section_by_name(".rela.eh_frame").iter_relocations()
            if r["r_info_type"] == 2 and r["r_addend"] == 0
            and tab.get_symbol(r["r_info_sym"])["st_shndx"] == sym["st_shndx"]]
    src = lib["frame_at"](elf.get_section_by_name(".eh_frame").data(), off-8)
    dst = lib["frame_at"](data, frame["fde"])
    check(src[12:17] == dst[12:17] == struct.pack("<IB", sym["st_size"], 0)
          and src[17:].rstrip(b"\0") == dst[17:].rstrip(b"\0"), "CFI program")
    return dict(object_frame=src.hex(), target_frame=dst.hex(), lsda_hex=None)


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

    check(all(dyn[k] == v for k, v in GOT.items()), "wrong GOT binding")
    check(read(0x2317472, 4).hex() == "48c1ea04" and
          read(0x23174a8, 7).hex() == "4c69c678010000", "caller input/output strides")
    functions = {}
    for name, obj in sorted(objects.items()):
        elf = ELFFile(BytesIO(obj))
        tab = elf.get_section_by_name(".symtab")
        for sym in tab.iter_symbols():
            if sym["st_info"]["type"] != "STT_FUNC" or not sym.name.startswith("_ZN"):
                continue
            for a in [*SLOTS, MAP, NEXT]:
                if a == PAIR and ".llvm." not in sym.name:
                    continue
                if NAMES[a] not in sym.name or index[a]["end"] - a != sym["st_size"]:
                    continue
                if a in functions:
                    old, prior = functions[a]
                    check(a in (QC, MAYBE_QC, ROWS) and prior.name == sym.name and
                          old.get_section(prior["st_shndx"]).data() == elf.get_section(sym["st_shndx"]).data(),
                          "ambiguous compiler symbol")
                functions[a] = (elf, sym)
    check(functions.keys() == SLOTS.keys() | {NEXT, MAP}, "missing symbol")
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
            kind = 9 if slot in GOT else 4
            callee = GOT.get(slot, slot)
            part = NAMES[callee] if callee in functions else NAMES[slot]
            check(r["r_info_type"] == kind and r["r_addend"] == -4 and part in label and
                  body[off:off+4] == bytes(4), "unexpected compiler field")
            if callee in functions:
                check(label.removeprefix(".text.") == functions[callee][1].name, "wrong helper symbol")
            masks.append(dict(offset=off, width=4, kind=kind, addend=-4))
            labels.append(label)
        copies = twins(code, base, body, masks, frames)
        calls = []
        if a in SITES:
            check({r["start"] for r in copies if r["slots"] == slots} == {a}, "unexpected twins")
            check(eligible[a] == frame["end"], "S3 extent")
            calls = incoming(code, base, a, frames)
            check([r["site"] for r in calls] == SITES[a] and all(r["caller"] == 0x2317460 for r in calls), "caller")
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
        metadata = frames_match(elf, sym, frame, data)
        damage = bytearray(data)
        cfi = 21 if frame["lsda"] is not None else 17
        for off in (frame["lsda"], frame["fde"] + cfi):
            if off is None:
                continue
            damage[off] ^= 1
            reject(frames_match, elf, sym, frame, damage)
            damage[off] ^= 1

        result = dict(**frame, **metadata, **metrics, callers=calls, matching_shapes=copies,
                      relocations=masks, symbols=labels, destinations=slots, symbol=sym.name,
                      target_body_sha256=sha(raw), source_body_sha256=sha(body), source_offset=len(blob))
        (records if a in SITES else helpers).append(result)
        blob += body

    negatives = []
    for a in (MAP, NEXT):
        elf, sym = functions[a]
        sec = elf.get_section(sym["st_shndx"])
        body = sec.data()
        check(len(body) == sym["st_size"] and sym["st_value"] == 0, "negative extent")
        fields = [dict(offset=r["r_offset"], width=4, kind=r["r_info_type"], addend=r["r_addend"])
                  for r in elf.get_section_by_name(".rela"+sec.name).iter_relocations()]
        metrics = compare(body, read(a, len(body)), fields)
        check(not metrics["relocation_qualified"], "unexpected tree match")
        negatives.append(dict(**metrics, start=a, symbol=sym.name, source_offset=len(blob), relocations=fields))
        blob += body
    return dict(records=records, helpers=helpers, negatives=negatives, got={hex(k): v for k, v in GOT.items()},
                caller=read(0x2317460, 206).hex(), resume_plt="_Unwind_Resume"), blob


def build_delta(records, bodies_sha, census_sha):
    base = HERE.relative_to(ROOT)
    code, evidence = [str(base / f) for f in ("bodies.bin", "census.json")]
    windows = []
    for i, r in enumerate(records):
        check(r["relocation_qualified"] and r["bytes"] == r["end"] - r["start"] > 0, "unqualified or length mismatch")
        windows.append(dict(id=WINDOW_PREFIX + format(r["start"], "x"),
                            label="alloc::vec::IntoIter::drop for pairs of consensus Arc handles",
                            component="consensus", dependency="rust-alloc", target="node115",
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
    shard = ROOT / f"research/byte-windows/dep-rust-alloc-02.json"
    check(str(shard.relative_to(ROOT)) in reg["shards"], "missing shard")
    doc = json.loads(shard.read_bytes())
    doc["windows"].extend(rows)
    shard.write_text(json.dumps(doc, separators=(",", ":")) + "\n")
    root.write_text(json.dumps(reg, separators=(",", ":")) + "\n")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--generate", action="store_true")
    parser.add_argument("--register", action="store_true")
    parser.add_argument("--target-dir", type=Path, default=ROOT/"work/consensus-pair-iter-deps")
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
    files = [HERE/"probe.rs", HERE/"carrier.rs", VIEWS, SUPPORT, lib["HELPERS"], HARNESS/"Cargo.lock", HARNESS/"Cargo.toml"]
    doc.update(target_sha256=DIGEST, compiler=version, rustc=BUILD, lib=LIB, binary=BIN, cargo=CARGO, rustflags=lib["FLAGS"],
               builds=2, object_sha256={k: sha(v) for k, v in sorted(objects.items())},
               inputs={str(p.relative_to(ROOT)): sha(p.read_bytes()) for p in files})
    for name, payload in (("bodies.bin", blob), ("census.json", (json.dumps(doc, indent=2)+"\n").encode())):
        if args.generate:
            (HERE/name).write_bytes(payload)
        check((HERE/name).read_bytes() == payload, "stale "+name)
    print("RE-001 #3929 #115", DIGEST)

    print("two identical sets of probe objects")
    for r in doc["records"] + doc["helpers"]:
        print(hex(r["start"]), r["raw_equal_bytes"], "/", r["bytes"], "raw equal,",
              len(r["relocations"]), "fields, no other differences")
    for r in doc["negatives"]:
        print(hex(r["start"]), len(r["non_relocation_difference_offsets"]), "differences outside RELA")
    print("passed one-bit changes, redirects, truncation, CFI and LSDA controls")
    if args.register:
        register_drops()
