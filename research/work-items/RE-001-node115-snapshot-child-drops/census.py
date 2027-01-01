"""RE-001 #3929, static recursive snapshot cleanup in node #115."""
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

WINDOW_PREFIX = "node115-snapshot-child-drops-"
HARNESS = HERE.parent / "RE-010-node115-l1-shared-hash-byte-matches/harness"
OLDER = HERE.parent / "RE-009-i3923-abci-lthash-entry-link"
BUFFER = HERE.parent / "RE-001-node115-blake3-buffer-drop"
CARGO = "cargo +1.95.0 build --offline --locked --release -j4 -p blake3"
FLAGS = "-Csave-temps -Csymbol-mangling-version=v0"
BUILD = ("rustc +1.95.0 --edition=2021 -O -Ccodegen-units=16 -Coverflow-checks=yes "
         "-Csymbol-mangling-version=v0 -Clto=thin -Csave-temps -Clinker=true "
         "-Cllvm-args=-inline-threshold=275")
CHILD, OPTIONAL, ITER, WRITER = 0x141abd0, 0x141c010, 0x141c180, 0x141b0e0
FREE, RESUME, PANIC = 0x64df4a0, 0x63f0a50, 0x64df4c0
SITES = {CHILD: [0x141ac6b, 0x141ad21, 0x141c0bb, 0x141c171],
         OPTIONAL: [0x141c1bd, 0x141c20c]}
ROOT_EDGES = [WRITER, FREE, CHILD, FREE, FREE, FREE, RESUME, CHILD, PANIC]
SLOTS = {CHILD: ROOT_EDGES, OPTIONAL: ROOT_EDGES,
         ITER: [OPTIONAL, FREE, OPTIONAL, FREE, RESUME, PANIC]}
NAMES = {CHILD: "12SnapshotRoot", OPTIONAL: "18SnapshotRootParent", ITER: "8IntoIter",
         WRITER: "9BufWriter", FREE: "_rjem_sdallocx", RESUME: "_Unwind_Resume",
         PANIC: "panic_in_cleanup"}
LABELS = {CHILD: "core::ptr::drop_in_place recursive snapshot child with boxed BLAKE3 writer",
          OPTIONAL: "core::ptr::drop_in_place optional snapshot parent with boxed BLAKE3 writer"}


def build(deps, allocator):
    jem, = allocator.glob("libtikv_jemallocator-*.rlib")
    blake, = deps.glob("libblake3-*.rlib")
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as out:
        subprocess.run(BUILD.split()+["-L", f"dependency={deps}", "-L", f"dependency={allocator}",
                       "--extern", f"blake3={blake}", "--extern", f"tikv_jemallocator={jem}",
                       "probe.rs", "--out-dir", out], cwd=HERE, check=True)
        return {p.name: p.read_bytes() for p in Path(out).glob("probe.probe.*.rcgu.o")}


def select(objects):
    functions = {}
    for obj in objects.values():
        elf = ELFFile(BytesIO(obj))
        for sym in elf.get_section_by_name(".symtab").iter_symbols():
            if sym["st_info"]["type"] != "STT_FUNC" or sym["st_info"]["bind"] != "STB_GLOBAL":
                continue
            for a in [*SLOTS, WRITER]:
                tag = "drop_in_place" if a in SITES else "Drop4drop"
                if NAMES[a] in sym.name and tag in sym.name:
                    check(a not in functions, "duplicate object symbol")
                    functions[a] = (elf, sym)
    check(functions.keys() == SLOTS.keys() | {WRITER}, "missing symbol")
    return functions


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
    functions = select(objects)
    writer, symbol = functions[WRITER]
    check("6Hasher" in symbol.name and writer.get_section(symbol["st_shndx"]).data()
          == (BUFFER/"bodies.bin").read_bytes(), "BufWriter specialization")
    blob, records, helpers = b"", [], []
    for a, slots in SLOTS.items():
        elf, sym = functions[a]
        frame = index[a]
        tab = elf.get_section_by_name(".symtab")
        sec = elf.get_section(sym["st_shndx"])
        body = sec.data()
        check(len(body) == sym["st_size"] == frame["end"]-a and sym["st_value"] == 0, "compiler extent")
        masks, labels = [], []
        table = elf.get_section_by_name(".rela"+sec.name)
        for r, slot in zip(table.iter_relocations(), slots, strict=True):
            off = r["r_offset"]
            ref = tab.get_symbol(r["r_info_sym"])
            label = ref.name or elf.get_section(ref["st_shndx"]).name
            kind = 9 if slot in (FREE, PANIC) else 4
            check(r["r_info_type"] == kind and r["r_addend"] == -4 and NAMES[slot] in label and
                  body[off:off+4] == bytes(4), "unexpected compiler field")
            check(body[off-1] == 0xe8 if kind == 4 else body[off-2:off] in
                  (b"\xff\x15", b"\xff\x25"), "operand encoding")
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

    return dict(records=records, helpers=helpers, panic=dyn[PANIC],
                free=dyn[FREE], resume_plt="_Unwind_Resume"), blob


def build_delta(records, bodies_sha, census_sha):
    base = HERE.relative_to(ROOT)
    code, evidence = [str(base / f) for f in ("bodies.bin", "census.json")]
    windows = []
    for i, r in enumerate(records):
        check(r["relocation_qualified"], "unqualified")
        if r["end"] <= r["start"]: raise ValueError("inverted range")
        windows.append(dict(id=WINDOW_PREFIX + format(r["start"], "x"),
                            label=LABELS[r["start"]],
                            component="foundation", dependency="rust-core", target="node115",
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
    shard = ROOT / "research/byte-windows/dep-rust-core-02.json"
    check(str(shard.relative_to(ROOT)) in reg["shards"], "missing shard")
    doc = json.loads(shard.read_bytes())
    doc["windows"].extend(rows)
    shard.write_text(json.dumps(doc, separators=(",", ":")) + "\n")
    root.write_text(json.dumps(reg, separators=(",", ":")) + "\n")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--generate", action="store_true")
    parser.add_argument("--register", action="store_true")
    parser.add_argument("--target-dir", type=Path, default=ROOT/"work/snapshot-child-deps")
    args = parser.parse_args()
    data = (ROOT/"artifacts/node/115/hl-node").read_bytes()
    check(sha(data) == DIGEST, "wrong target")
    version = subprocess.check_output(["rustc", "+1.95.0", "-Vv"], text=True)
    check("59807616e1fa2540724bfbac14d7976d7e4a3860" in version, "wrong compiler")

    out = args.target_dir.resolve()
    old = out/"arrayvec078"
    for manifest, folder, extra in ((HARNESS, out, ["-p", "tikv-jemallocator"]), (OLDER, old, [])):
        subprocess.run(CARGO.split()+extra+["--target-dir", folder], cwd=manifest,
                       env=dict(os.environ, RUSTFLAGS=FLAGS), check=True)
    allocator, deps = out/"release/deps", old/"release/deps"
    objects = build(deps, allocator)
    check(objects == build(deps, allocator), "different objects")
    doc, blob = analyze(data, objects)
    negative = select(build(allocator, allocator))
    lengths = [negative[a][1]["st_size"] for a in SITES]
    check(lengths == [318, 318], "ArrayVec 0.7.9 negative")
    files = [HERE/"probe.rs", SUPPORT, lib["HELPERS"], lib["LEDGER"], BUFFER/"bodies.bin",
             HARNESS/"Cargo.lock", HARNESS/"Cargo.toml", OLDER/"Cargo.lock", OLDER/"Cargo.toml"]
    doc.update(target_sha256=DIGEST, compiler=version, rustc=BUILD, cargo=CARGO, rustflags=FLAGS,
               arrayvec_079_lengths=lengths,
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
    print("ArrayVec 0.7.9 negative", lengths)
    print("passed one-bit changes, redirects, truncation, CFI and LSDA controls")
    if args.register:
        register_drops()
