"""RE-001, static #115 VecVisitor comparisons over state record layout representatives."""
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
WINDOW_PREFIX = "node115-clearinghouse-visitor-"
CARGO = "cargo +1.95.0 build --offline --locked --release -j4"
FLAGS = "-C save-temps -C symbol-mangling-version=v0"
RUST = ("rustc +1.95.0 --edition=2021 -O -Coverflow-checks=yes "
        "-Csymbol-mangling-version=v0 -Ccodegen-units=16")
LIB = "--crate-type=rlib -Clinker-plugin-lto -Cembed-bitcode=yes"
BIN = "-Clinker=true -Csave-temps -Clto=thin"
SEQ, EXT = 0x2680850, 0x26866a0
ALLOC, COPY, GROW, FREE, ERROR, PANIC = 0x64df480, 0x64df508, 0x64e6118, 0x64df4a0, 0x64df498, 0x64df4c0
ROW, TEMP, VEC, RESUME, MESSAGE = 0x230f810, 0x26b3800, 0x26b6910, 0x63f0a50, 0x641ccb0
RECEIPT, DEX = 0x2677f20, 0x267e240
TYPES = {
    SEQ: ("Clearinghouse", "SeqAccess", "risk", 1296, 0x17cf290, 0x17cf518),
    EXT: ("Clearinghouse", "ExtDeserializer", "risk", 1296, 0x17cf290, 0x17cfb45),
    RECEIPT: ("ReceiptWire", "SeqAccess", "evm", 40, 0x1a3cfa0, 0x1a3d157),
    DEX: ("PerpDex", "ExtDeserializer", "exchange", 512, 0x17d6d50, 0x17d7605),
}
SLOTS = {
    RECEIPT: [ALLOC, 0x1c49f40, 0x64e6068, 0x2310540, FREE, ERROR, 0x26ae430, PANIC,
              0x2310540, FREE, RESUME, PANIC, 0x26b3210, RESUME, PANIC],
    DEX: [COPY, 0x283f110, 0x284f780, COPY, 0x64e60c8, MESSAGE, 0x230c6f0, FREE,
          0x26b1390, PANIC, 0x26b5610, PANIC, 0x230c6f0, RESUME, FREE, RESUME, PANIC],
    SEQ: [ALLOC, COPY, 0x1beb080, GROW, ROW, FREE, ERROR, TEMP, PANIC, ROW,
          FREE, RESUME, PANIC, VEC, RESUME, PANIC],
    EXT: [COPY, 0x2710060, 0x27237e0, COPY, GROW, MESSAGE, ROW, FREE, TEMP,
          PANIC, VEC, PANIC, ROW, RESUME, FREE, RESUME, PANIC],
}
GOT = {0x64e6068: (0x5962770, "grow_one"), 0x64e60c8: (0x43bc6e0, "grow_one"),
       ALLOC: (0x6355830, "_rjem_malloc"), GROW: (0x43bd1d0, "grow_one"),
       FREE: (0x635de30, "_rjem_sdallocx"), ERROR: (0x141e264, "handle_error"),
       PANIC: (0x1680cab, "panic_in_cleanup")}
CALL = {0x283f110: "visit_bytes", 0x284f780: "visit_i8", 0x1c49f40: "any_inner",
        0x230c6f0: "drop_in_place", 0x26b1390: "drop_in_place", 0x26b5610: "drop_in_place",
        0x2310540: "drop_in_place", 0x26ae430: "drop_in_place", 0x26b3210: "drop_in_place",
        ROW: "drop_in_place", TEMP: "drop_in_place", VEC: "drop_in_place",
        0x1beb080: "any_inner", 0x2710060: "visit_bytes", 0x27237e0: "visit_i8",
        RESUME: "_Unwind_Resume"}


def build(deps):
    args = RUST.split() + ["-L", f"dependency={deps}"]
    for name in ("serde", "rmp_serde", "tikv_jemallocator"):
        found = sorted(deps.glob("lib" + name + "-*.rlib"))
        check(len(found) == 1, "expected exactly one " + name + " rlib")
        path = found[0]
        args += ["--extern", f"{name}={path}"]
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as tmp:
        args += ["--out-dir", tmp]
        subprocess.run(args + LIB.split() + ["probe.rs"], cwd=HERE, check=True)
        subprocess.run(args + BIN.split() + ["--extern", f"probe={tmp}/libprobe.rlib", "root.rs"],
                       cwd=HERE, check=True)
        return {p.name: p.read_bytes() for p in Path(tmp).glob("root.probe.*.rcgu.o")}


def unwind(elf, sym, frame, data):
    tab = elf.get_section_by_name(".symtab")
    refs = {r["r_offset"]: tab.get_symbol(r["r_info_sym"])["st_shndx"]
            for r in elf.get_section_by_name(".rela.eh_frame").iter_relocations()
            if r["r_info_type"] == 2 and r["r_addend"] == 0}
    off, = [p for p, idx in refs.items() if idx == sym["st_shndx"]]
    src = frame_at(elf.get_section_by_name(".eh_frame").data(), off-8)
    dst = frame_at(data, frame["fde"])
    section = elf.get_section(refs[off+9])
    check(section.name == ".gcc_except_table." + sym.name, "LSDA reference")
    lsda = section.data()
    check(data[frame["lsda"]:frame["lsda"]+len(lsda)] == lsda, "exception table")
    check(src[12:17] == dst[12:17] == struct.pack("<IB", sym["st_size"], 4)
          and src[21:].rstrip(b"\0") == dst[21:].rstrip(b"\0"), "CFI program")
    return dict(object_frame=src.hex(), target_frame=dst.hex(), lsda_hex=lsda.hex())


def rejected(fn, *args):
    try:
        fn(*args)
    except ValueError:
        return
    raise ValueError("accepted corruption: " + fn.__name__)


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
    for site, stride in [(0x43bd1f5, 1296), (0x5962796, 40), (0x43bc706, 512)]:
        check(read(site, 12) == bytes.fromhex("41b80800000041b9") + struct.pack("<I", stride),
              "grow layout")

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

    def message(label):
        elf, sym = definitions[label]
        sec = elf.get_section(sym["st_shndx"])
        record = sec.data()
        check(record == read(MESSAGE, 24) and len(record) == 24, "message descriptor")
        r, = elf.get_section_by_name(".rela" + sec.name).iter_relocations()
        check(r["r_offset"] == 0 and r["r_info_type"] == 1, "message relocation")
        ss = elf.get_section_by_name(".symtab").get_symbol(r["r_info_sym"])
        i = ss["st_value"] + r["r_addend"]
        string = elf.get_section(ss["st_shndx"]).data()[i:i+27]
        check(string == read(dyn[MESSAGE], 27) == b"failed to fill whole buffer", "message text")
        return dict(address=dyn[MESSAGE], text=string.decode(), descriptor=record.hex())

    evidence = []
    for site, va, literal in [(0x1851c07, 0x459810, b"PerpDexs"),
                              (0x199d3a5, 0x459810, b"PerpDexs"),
                              (0x196a734, 0x459188, b"receipts"),
                              (0x1c4ac78, 0x5c894c, b"tx_type"),
                              (0x1c4b00e, 0x5c895a, b"cumulative_gas_used"),
                              (0x1ac8a59, 0x5f6d43, b"Clearinghouses"),
                              (0x1ac963f, 0x5f6d43, b"Clearinghouses"),
                              (0x1becad2, 0x5c876e, b"user_states"),
                              (0x1becec5, 0x5cac3a, b"oracle"),
                              (0x1bed165, 0x5cac51, b"total_non_bridge_deposit"),
                              (0x1bee1b4, 0x5cad52, b"isolated_oracle")]:
        inst = read(site, 7)
        check(inst[1] == 0x8d and read(va, len(literal)) == literal, "reader literal")
        destination(inst, site, 3, va)
        evidence.append(dict(site=site, address=va, text=literal.decode(), instruction=inst.hex()))
    outer = incoming(code, base, 0x17cf290, frames)
    check([r["site"] for r in outer] == [0x1ac8a70, 0x1ac9646], "outer callers")
    for root, sites in [(0x17d6d50, [0x1851c1e, 0x199d3bc]), (0x1a3cfa0, [0x1969a01, 0x196a54e])]:
        calls = incoming(code, base, root, frames)
        check([r["site"] for r in calls] == sites, "sibling callers")
        outer.extend(calls)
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
            elif dest == MESSAGE:
                check(kind == 2, "message PC32")
                edge.update(message(label))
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
    return dict(records=records, literals=evidence, outer_callers=outer), blob


def build_delta(records, bodies_sha, census_sha):
    base = HERE.relative_to(ROOT)
    code, evidence = [str(base / f) for f in ("bodies.bin", "census.json")]
    windows = []
    for i, r in enumerate(records):
        check(r["relocation_qualified"], "unqualified")
        name, _, owner, size, *_ = TYPES[r["start"]]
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
    parser.add_argument("--target-dir", type=Path, default=ROOT/"work/clearinghouse-visitor-deps")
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
    files = [HERE/"probe.rs", HERE/"root.rs", HELPERS, HARNESS/"Cargo.lock", HARNESS/"Cargo.toml"]
    doc.update(target_sha256=DIGEST, compiler=version, cargo=CARGO, rustflags=FLAGS,
               rustc=RUST, lib=LIB, bin=BIN, builds=2,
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
