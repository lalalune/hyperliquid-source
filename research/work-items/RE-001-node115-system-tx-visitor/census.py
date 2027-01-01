"""RE-001, static #115 VecVisitor comparisons over SystemTxWire layout representatives."""
import argparse
import csv
from io import BytesIO
import json
import os
from pathlib import Path
import runpy
import struct
import subprocess
import sys
import tempfile

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
HELPERS = HERE.parent / "RE-001-node115-map-choice-drops/census.py"
HARNESS = HERE.parent / "RE-008-alt-global-votes/harness"
LEDGER = HERE.parent / "RE-001-node115-fde-residual-ledger-s3/residual.tsv"
common = runpy.run_path(str(HELPERS))
sha, check, destination, incoming, twins, frame_at, compare, eh_frame_records = (
    common[k] for k in "sha check destination incoming twins frame_at compare eh_frame_records".split())
DIGEST = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
WINDOW_PREFIX = "node115-system-tx-visitor-"
CARGO = "cargo +1.95.0 build --offline --locked --release -j4"
FLAGS = "-C save-temps -C symbol-mangling-version=v0"
RUST = ("rustc +1.95.0 --edition=2021 -O -Coverflow-checks=yes "
        "-Csymbol-mangling-version=v0 -Ccodegen-units=4 -Cllvm-args=-import-instr-limit=120")
LIB = "--crate-type=rlib -Clinker-plugin-lto -Cembed-bitcode=yes"
BIN = "-Clinker=true -Csave-temps -Clto=thin"
BYTES_SRC = ROOT/"src/node115-l1-block-number-precompile/vendor/bytes-1.11.1/src/lib.rs"
BYTES_FLAGS = ('rustc +1.95.0 --edition=2021 -O -Coverflow-checks=yes --crate-name=bytes '
               '--crate-type=rlib --cfg feature="std" -Cembed-bitcode=yes -Clinker-plugin-lto')
VISITOR, TAG, LOCATION, RESUME = 0x267fd40, 0x4507f0, 0x642e2b8, 0x63f0a50
COPY, FREE, PANIC = 0x64df508, 0x64df4a0, 0x64df4c0
TYPES = {VISITOR: ("SystemTxWire", "SeqDeserializer", "storage", 288, 0x196d300, 0x196d7b2)}
SLOTS = {VISITOR: [0x64df480, 0x64df498, COPY, 0x2d23580, TAG, 0x64e6138, 0x2327e80,
                   FREE, LOCATION, 0x64df520, FREE, RESUME, 0x26b1f80, PANIC, 0x26b5ba0, RESUME, PANIC]}
GOT = {0x64df480: (0x6355830, "_rjem_malloc"), 0x64e6138: (0x43bcfa0, "grow_one"),
       FREE: (0x635de30, "_rjem_sdallocx"), 0x64df498: (0x141e264, "handle_error"),
       PANIC: (0x1680cab, "panic_in_cleanup"), 0x64df520: (0x1681da0, "panic_const_add_overflow")}
CALL = {0x2d23580: "U8Deserializer", 0x2327e80: "Drop4drop", 0x26b1f80: "drop_in_place",
        0x26b5ba0: "drop_in_place", RESUME: "_Unwind_Resume"}


def build(deps):
    args = RUST.split() + ["-L", f"dependency={deps}"]
    for name in ("serde", "rmp_serde", "tikv_jemallocator"):
        path, = deps.glob("lib" + name + "-*.rlib")
        args += ["--extern", f"{name}={path}"]
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as tmp:
        subprocess.run(BYTES_FLAGS.split() + [str(BYTES_SRC), "--out-dir", tmp], check=True)
        args += ["--out-dir", tmp, "-L", f"dependency={tmp}", "--extern", f"bytes={tmp}/libbytes.rlib"]
        subprocess.run(args + LIB.split() + ["probe.rs"], cwd=HERE, check=True)
        subprocess.run(args + BIN.split() + ["--extern", f"probe={tmp}/libprobe.rlib", "root.rs"],
                       cwd=HERE, check=True)
        return {p.name: p.read_bytes() for p in Path(tmp).glob("root.probe.*.rcgu.o")}


VISITORS = HERE.parent/"RE-001-node115-book-entry-visitors/census.py"
support = runpy.run_path(str(VISITORS))
unwind, rejected = support["unwind"], support["rejected"]


def analyze(objects, data):
    _, frames = eh_frame_records(data)
    index = {f["start"]: f for f in frames}
    node = ELFFile(BytesIO(data))
    text = node.get_section_by_name(".text")
    base, code = text["sh_addr"], text.data()

    def read(a, n):
        pos, = node.address_offsets(a)
        return data[pos:pos+n]

    dyn = {}
    imports = {}
    for sec in (".rela.dyn", ".rela.plt"):
        for a, info, val in struct.iter_unpack("<QQq", node.get_section_by_name(sec).data()):
            if info == 8:
                dyn[a] = val
            elif info & 0xffffffff in (6, 7):
                imports[a] = node.get_section_by_name(".dynsym").get_symbol(info >> 32).name
    check(imports[COPY] == "memcpy" and read(RESUME, 2) == b"\xff\x25" and
          imports[common["rel32"](read(RESUME, 6), RESUME, 2)] == "_Unwind_Resume", "imports")
    check(all(dyn[k] == v[0] for k, v in GOT.items()), "GOT resolution")
    check(read(0x43bcfc6, 12) == bytes.fromhex("41b81000000041b920010000"), "grow layout")

    definitions = {}
    roots = {}
    for name, obj in sorted(objects.items()):
        elf = ELFFile(BytesIO(obj))
        for s in elf.get_section_by_name(".symtab").iter_symbols():
            if not s.name or not isinstance(s["st_shndx"], int):
                continue
            if "anon." in s.name:
                definitions[s.name] = elf, s
            if all(k in s.name for k in ("VecVisitor", "visit_seq")):
                for a, (record, typ, *_) in TYPES.items():
                    if record in s.name and typ in s.name and s["st_info"]["type"] == "STT_FUNC":
                        check(a not in roots, "duplicate visitor")
                        roots[a] = (elf, s, typ, name)
    check(roots.keys() == SLOTS.keys(), "missing visitor")

    def location(label):
        elf, sym = definitions[label]
        sec = elf.get_section(sym["st_shndx"])
        r, = elf.get_section_by_name(".rela" + sec.name).iter_relocations()
        check(r["r_offset"] == r["r_addend"] == 0 and r["r_info_type"] == 1, "absolute pointer")
        ref = elf.get_section_by_name(".symtab").get_symbol(r["r_info_sym"])
        obj, ref = definitions[ref.name]
        value = obj.get_section(ref["st_shndx"]).data()
        length = struct.unpack_from("<Q", sec.data(), 8)[0]
        check(value[:length].endswith(b"serde_core-1.0.229/src/de/value.rs") and
              read(dyn[LOCATION], 64).endswith(b"serde_core/src/de/value.rs"), "location suffix")
        check(sec.data()[16:] == struct.pack("<II", 1096, 17) and
              read(LOCATION, 24) == struct.pack("<QQII", 0, 64, 1096, 17), "overflow location")
        return dict(path_suffix="src/de/value.rs", line=1096, column=17,
                    target_path=dyn[LOCATION], path_prefix_and_length_equal=False)

    evidence = []
    for site, va, literal_text in [(0x196b99a, 0x5ca767, b"system_txs"),
                                   (0x1be3775, 0x5ca3ee, b"tx"), (0x1be4413, 0x5ca3ee, b"tx"),
                                   (0x1be4465, 0x459f2c, b"from"), (0x1be44b4, 0x5ca3f0, b"receipt")]:
        inst = read(site, 7)
        check(inst[1] == 0x8d and read(va, len(literal_text)) == literal_text, "reader literal")
        destination(inst, site, 3, va)
        evidence.append(dict(site=site, address=va, text=literal_text.decode(), instruction=inst.hex()))
    outer = incoming(code, base, 0x196d300, frames)
    check([(r["caller"], r["site"]) for r in outer] ==
          [(0x1968f20, 0x1969813), (0x1968f20, 0x196ae60)], "archive callers")
    sibling = incoming(code, base, 0x2689540, frames)
    check([(r["caller"], r["site"]) for r in sibling] == [(0x196d300, 0x196d4b7)], "array caller")
    destination(read(0x268960a, 5), 0x268960a, 1, 0x1be2370)
    with LEDGER.open() as f:
        ledger = {int(r["start_va"], 16): r for r in csv.DictReader(f, delimiter="\t")}
    records, blob = [], b""
    for a, slots in SLOTS.items():
        elf, sym, typ, obj = roots[a]
        frame, row = index[a], ledger[a]
        sec = elf.get_section(sym["st_shndx"])
        body = sec.data()
        check(sec.name == ".text."+sym.name and sym["st_value"] == 0 and
              len(body) == sym["st_size"] == frame["end"]-a == int(row["size"]) and
              not row["same_neighbour_attribution_inference"], "full unowned FDE")
        raw = read(a, len(body))
        masks, edges = [], []
        table = elf.get_section_by_name(".rela"+sec.name)
        for r, dest in zip(table.iter_relocations(), slots, strict=True):
            offset, kind = r["r_offset"], r["r_info_type"]
            label = elf.get_section_by_name(".symtab").get_symbol(r["r_info_sym"]).name
            check(r["r_addend"] == -4 and body[offset:offset+4] == bytes(4), "source field")
            destination(raw, a, offset, dest)
            masks.append(dict(offset=offset, width=4, kind=kind, addend=-4))
            edge = dict(symbol=label, destination=dest, target_field=raw[offset:offset+4].hex())
            if dest in GOT:
                check(kind == 9 and GOT[dest][1] in label, "GOT symbol")
                edge["points_to"] = dyn[dest]
            elif dest == COPY:
                check(kind == 9 and label == imports[dest], "copy import")
            elif dest == TAG:
                ref = elf.get_section_by_name(".symtab").get_symbol(r["r_info_sym"])
                off = ref["st_value"]
                tag = elf.get_section(ref["st_shndx"]).data()[off:off+16]
                check(kind == 2 and tag == read(TAG, 16) == (5).to_bytes(16, "little"), "error tag")
                edge["tag_hex"] = tag.hex()
            elif dest == LOCATION:
                check(kind == 2, "location PC32")
                edge.update(location(label))
                edge["symbol"] = "anonymous serde_core Location (build path dependent)"
            else:
                check(kind == 4 and CALL[dest] in label and (dest in index or dest == RESUME), "call")
                if dest in index:
                    edge["callee_end"] = index[dest]["end"]
            edges.append(edge)
        metrics = compare(body, raw, masks)
        check(metrics["relocation_qualified"], "body mismatch")
        check(not compare(bytes([body[0]^1])+body[1:], raw, masks)["relocation_qualified"], "opcode")
        rejected(compare, body[:-1], raw, masks)
        for mask, dest in zip(masks, slots, strict=True):
            offset = mask["offset"]
            bad = bytearray(raw)
            bad[offset] ^= 1
            check(compare(body, bad, masks)["relocation_qualified"], "redirect test setup")
            rejected(destination, bad, a, offset, dest)
        metadata = unwind(elf, sym, frame, data)
        damaged = bytearray(data)
        for pos in (frame["lsda"], frame["fde"]+21):
            damaged[pos] ^= 1
            rejected(unwind, elf, sym, frame, damaged)
            damaged[pos] ^= 1
        refs = incoming(code, base, a, frames)
        check([(r["caller"], r["site"]) for r in refs] ==
              [TYPES[a][-2:]], "visitor callers")
        copies = twins(code, base, body, masks, frames)
        check([c["start"] for c in copies if c["slots"] == slots] == [a], "ambiguous body")
        records.append(dict(**frame, **metrics, **metadata, name=sym.name, access=typ,
                            object=obj, source_offset=len(blob), source_body_sha256=sha(body),
                            target_body_sha256=sha(raw), relocations=masks, edges=edges,
                            callers=refs, matching_shapes=copies))
        blob += body
    return dict(records=records, literals=evidence, outer_callers=outer, array_calls=sibling), blob


def build_delta(records, bodies_sha, census_sha):
    base = HERE.relative_to(ROOT)
    code, evidence = [str(base / f) for f in ("bodies.bin", "census.json")]
    windows = []
    for i, r in enumerate(records):
        check(r["relocation_qualified"], "unqualified")
        name, _, owner, size, *_ = TYPES[r["start"]]
        if r["bytes"] != r["end"] - r["start"]: raise ValueError("source length mismatch")
        windows.append(dict(id=WINDOW_PREFIX + format(r["start"], "x"),
                            label="serde_core VecVisitor::visit_seq rmp-serde " + r["access"] +
                                  f" over {size}-byte {name} layout representative",
                            component=owner, dependency="vendored-crates", target="node115",
                            start=r["start"], end=r["end"], target_body_sha256=r["target_body_sha256"],
                            source=dict(path=code, offset=r["source_offset"], length=r["bytes"],
                                        encoding="binary", body_sha256=r["source_body_sha256"]),
                            source_kind="published-crate generic instantiated over packet stand-in types",
                            boundary_basis="Complete #115 FDE and rustc STT_FUNC with corresponding CFI",
                            evidence=evidence, relocations=dict(path=evidence, pointer=["records", i, "relocations"])))
    return dict(windows=windows, evidence_sha256={code: bodies_sha, evidence: census_sha})


def register_visitors():
    from register_census_delta import register
    root = ROOT / "research/byte-windows.json"
    shard = ROOT / "research/byte-windows/dep-vendored-crates-05.json"
    check(str(shard.relative_to(ROOT)) in json.loads(root.read_bytes())["shards"], "missing shard")
    register(HERE)
    reg, doc = [json.loads(p.read_bytes()) for p in (root, shard)]
    rows = reg["windows"][-len(SLOTS):]
    check([w["id"] for w in rows] == [WINDOW_PREFIX + format(a, "x") for a in SLOTS], "registration")
    doc["windows"].extend(rows)
    del reg["windows"][-len(SLOTS):]
    for path, payload in ((root, reg), (shard, doc)):
        path.write_text(json.dumps(payload, separators=(",", ":")) + "\n")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--generate", action="store_true")
    parser.add_argument("--register", action="store_true")
    parser.add_argument("--target-dir", type=Path, default=ROOT/"work/system-tx-visitor-deps")
    args = parser.parse_args()
    data = (ROOT/"artifacts/node/115/hl-node").read_bytes()
    check(sha(data) == DIGEST, "wrong target")
    version = subprocess.check_output(["rustc", "+1.95.0", "-Vv"], text=True)
    check("59807616e1fa2540724bfbac14d7976d7e4a3860" in version, "wrong compiler")
    out = args.target_dir.resolve()
    subprocess.run(CARGO.split() + ["--target-dir", out], cwd=HARNESS,
                   env=dict(os.environ, RUSTFLAGS=FLAGS), check=True)
    objects = build(out/"release/deps")
    check(objects and objects == build(out/"release/deps"), "object reproducibility")
    doc, blob = analyze(objects, data)
    files = [HERE/"probe.rs", HERE/"root.rs", HELPERS, VISITORS, BYTES_SRC, HARNESS/"Cargo.lock", HARNESS/"Cargo.toml"]
    doc.update(target_sha256=DIGEST, compiler=version, cargo=CARGO, rustflags=FLAGS,
               rustc=RUST, rustc_bytes=BYTES_FLAGS, lib=LIB, bin=BIN, builds=2,
               inputs={str(p.relative_to(ROOT)): sha(p.read_bytes()) for p in files})
    for name, payload in (("bodies.bin", blob), ("census.json", (json.dumps(doc, indent=2)+"\n").encode())):
        if args.generate:
            (HERE/name).write_bytes(payload)
        check((HERE/name).read_bytes() == payload, "stale "+name)
    print("RE-001 #3929 #115", DIGEST)
    print("identical probe objects across two builds", len(objects))
    for r in doc["records"]:
        print(hex(r["start"]), r["access"], r["raw_equal_bytes"], "/", r["bytes"], "raw equal,",
              len(r["relocations"]), "RELA, outside equal", r["bytes"]-4*len(r["relocations"]),
              "shape count", len(r["matching_shapes"]))
    print("passed opcode, truncation, LSDA, CFI and all operand redirect controls")
    if args.register:
        register_visitors()
