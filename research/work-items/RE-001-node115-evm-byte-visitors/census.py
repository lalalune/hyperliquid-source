"""RE-001, static #115 VecVisitor comparisons over copied bytes for three EVM layout representatives."""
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
WINDOW_PREFIX = "node115-evm-byte-visitors-"
CARGO = "cargo +1.95.0 build --offline --locked --release -j4"
FLAGS = "-C save-temps -C symbol-mangling-version=v0"
RUST = ("rustc +1.95.0 --edition=2021 -O -Coverflow-checks=yes "
        "-Csymbol-mangling-version=v0 -Ccodegen-units=16 "
        "-Cllvm-args=-inline-threshold=350 -Cllvm-args=-inlinecold-threshold=90")
LIB = "--crate-type=rlib -Clinker-plugin-lto -Cembed-bitcode=yes"
BIN = "-Clinker=true -Csave-temps -Clto=thin"
BYTES_SRC = ROOT/"src/node115-l1-block-number-precompile/vendor/bytes-1.11.1/src/lib.rs"
BYTES_FLAGS = ('rustc +1.95.0 --edition=2021 -O -Coverflow-checks=yes --crate-name=bytes '
               '--crate-type=rlib --cfg feature="std" -Cembed-bitcode=yes -Clinker-plugin-lto')

AUTH, HEADER = 0x267e7a0, 0x2686b50
ALLOC, FREE, ERROR, OVERFLOW = 0x64df480, 0x64df4a0, 0x64df498, 0x64df520
RESUME, COPY, PANIC = 0x63f0a50, 0x64df508, 0x64df4c0
LOCATION, EXPECTED, FORMAT, CUSTOM, DROP = 0x642e2b8, 0x2d49fb0, 0x44f07a, 0x18be120, 0x26b57d0
GOT = {ALLOC: (0x6355830, "_rjem_malloc"), FREE: (0x635de30, "_rjem_sdallocx"),
       PANIC: (0x1680cab, "panic_in_cleanup"), ERROR: (0x141e264, "handle_error"),
       OVERFLOW: (0x1681da0, "panic_const_add_overflow"), 0x64dfed0: (0x5c4f380, "Unexpected"),
       0x64df6e8: (0x141e3a0, "format_inner")}
CALL = {RESUME: "_Unwind_Resume", CUSTOM: "6custom", DROP: "drop_in_place"}
TYPES = {AUTH: ("SignedAuthorizationWire", "SeqDeserializer", "evm", 128, 0x1a49c60, 0x1a4a129),
         HEADER: ("Header", "SeqDeserializer", "evm", 768, 0x1aaa8b0, 0x1aaad62)}
VTABLES = {0x642c558: (AUTH, 0x22f5aa0, 0x4814ec), 0x642c498: (HEADER, 0x22f5b40, 0x458b5c)}
INVALID = [0x64dfed0, EXPECTED, FORMAT, CUSTOM, FREE]
SLOTS = {AUTH: [ALLOC, 0x642c558] + INVALID + [ERROR, LOCATION, OVERFLOW, FREE, RESUME],
         HEADER: [ALLOC, ERROR, 0x642c498] + INVALID + [LOCATION, OVERFLOW, DROP, RESUME, PANIC]}
HELPER_SLOTS = {EXPECTED: [], CUSTOM: [0x64df6e8, ALLOC, COPY, ERROR],
                DROP: [FREE, FREE, RESUME, PANIC]}


LOG, VISIT, ROW, CLEAN, VECTOR = 0x268d850, 0x2960920, 0x26aeda0, 0x2309a30, 0x26b3fa0
LOG_RUST = RUST.replace("threshold=350", "threshold=290").replace("threshold=90", "threshold=45")
TYPES[LOG] = ("Log", "SeqDeserializer", "evm", 80, 0x1ae5af0, 0x1ae5fa2)
VTABLES[0x6440fc8] = (LOG, 0x29b0550, 0x601edd)
GOT[0x64dfa48] = (0x1437200, "grow_one")
CALL.update({VISIT: "visit_u8", ROW: "drop_in_place", CLEAN: "drop_in_place", VECTOR: "drop_in_place"})
SLOTS[LOG] = [ALLOC, ERROR, VISIT, 0x64dfa48, FREE, FREE, LOCATION, OVERFLOW, ROW,
              PANIC, CLEAN, FREE, RESUME, PANIC, VECTOR, RESUME, PANIC]
HELPER_SLOTS.update({VISIT: [0x6440fc8, 0x64dfed0, EXPECTED, FORMAT, CUSTOM],
                     ROW: [FREE], CLEAN: [FREE], VECTOR: [FREE, FREE, CLEAN, FREE, RESUME, PANIC]})


def build(deps, probe, flags):
    args = flags.split() + ["-L", f"dependency={deps}"]
    for name in ("serde", "rmp_serde", "tikv_jemallocator"):
        path, = deps.glob("lib" + name + "-*.rlib")
        args += ["--extern", f"{name}={path}"]
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as tmp:
        subprocess.run(BYTES_FLAGS.split() + [str(BYTES_SRC), "--out-dir", tmp], check=True)
        args += ["--out-dir", tmp, "-L", f"dependency={tmp}", "--extern", f"bytes={tmp}/libbytes.rlib"]
        subprocess.run(args + LIB.split() + [probe], cwd=HERE, check=True)
        subprocess.run(args + BIN.split() + ["--extern", f"probe={tmp}/libprobe.rlib", "root.rs"],
                       cwd=HERE, check=True)
        return {p.name: p.read_bytes() for p in Path(tmp).glob("root.probe.*.rcgu.o")}


VISITORS = HERE.parent/"RE-001-node115-book-entry-visitors/census.py"
support = runpy.run_path(str(VISITORS))
unwind, rejected = support["unwind"], support["rejected"]


def analyze(objects, data, selected):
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
    check(read(0x1437226, 12) == bytes.fromhex("41b80800000041b950000000"), "log grow layout")
    definitions = {}
    helpers = {}
    roots = {}
    for name, obj in sorted(objects.items()):
        elf = ELFFile(BytesIO(obj))
        for s in elf.get_section_by_name(".symtab").iter_symbols():
            if not s.name or not isinstance(s["st_shndx"], int):
                continue
            if s.name.startswith("anon.") or s["st_info"]["type"] == "STT_FUNC":
                definitions[s.name] = elf, s
            if all(k in s.name for k in ("VecVisitor", "visit_seq")):
                for a, (record, typ, *_) in TYPES.items():
                    if a in selected and record in s.name and typ in s.name and s["st_info"]["type"] == "STT_FUNC":
                        check(all(k in s.name for k in ("Copied", "Iterh", "rmp_serde")), "byte access")
                        check(a not in roots, "duplicate visitor")
                        roots[a] = (elf, s, typ, name)
    check(roots.keys() == set(selected), "missing visitor")


    def reference(elf, sec, offset, kind, addend):
        ref, = elf.get_section_by_name(".rela"+sec.name).iter_relocations()
        check((ref["r_offset"], ref["r_info_type"], ref["r_addend"]) ==
              (offset, kind, addend), "data relocation")
        return elf.get_section_by_name(".symtab").get_symbol(ref["r_info_sym"])

    def literal(label, dest, slot):
        elf, sym = definitions[label]
        sec = elf.get_section(sym["st_shndx"])
        start = sym["st_value"]
        block = sec.data()[start:start+sym["st_size"]]
        if dest == FORMAT:
            check(block == read(dest, 30) == b"\x0einvalid type: \xc0\x0b, expected \xc0\x00", "format")
            return dict(format_hex=block.hex())
        if dest == LOCATION:
            ref = reference(elf, sec, 0, 1, 0)
            other, path = definitions[ref.name]
            n = struct.unpack_from("<Q", block, 8)[0]
            off = path["st_value"]
            check(other.get_section(path["st_shndx"]).data()[off:off+n].endswith(
                  b"serde_core-1.0.229/src/de/value.rs") and
                  read(slot, 64).endswith(b"serde_core/src/de/value.rs"), "overflow file")
            check(block[16:] == struct.pack("<II", 1096, 17) and
                  read(dest, 24) == struct.pack("<QQII", 0, 64, 1096, 17), "overflow location")
            return dict(target_path=slot, suffix="src/de/value.rs", line=1096, column=17)
        root, fmt, text = VTABLES[dest]
        check(block == read(dest, 32) == struct.pack("<4Q", 0, 0, 1, 0) and
              slot == fmt and all(dest+i not in dyn for i in (0, 8, 16)), "expected vtable")
        ref = reference(elf, sec, 24, 1, 0)
        expected = "LogFlattenDeserializer" if root == LOG else TYPES[root][0]
        check("Expected3fmt" in ref.name and expected in ref.name, "formatter")
        other, fn = definitions[ref.name]
        section = other.get_section(fn["st_shndx"])
        name = reference(other, section, 14, 2, -4)
        value = ("struct "+expected).encode()
        check(other.get_section(name["st_shndx"]).data()[name["st_value"]:][:len(value)] ==
              read(text, len(value)) == value, "expected name")
        body = section.data()
        check(fn["st_size"] == len(body) == index[fmt]["end"]-fmt == 25, "formatter size")
        raw = read(fmt, 25)
        destination(raw, fmt, 14, text)
        check(raw[:14]+raw[18:] == body[:14]+body[18:], "formatter body")
        return dict(fmt=fmt, text=text, value=value.decode(), object_hex=body.hex(), target_hex=raw.hex())

    def helper(label, addr):
        obj, fn = definitions[label]
        sec = obj.get_section(fn["st_shndx"])
        body = sec.data()
        check(fn["st_value"] == 0 and len(body) == fn["st_size"] == index[addr]["end"]-addr,
              "helper extent")
        raw = read(addr, len(body))
        rel = obj.get_section_by_name(".rela"+sec.name)
        masks, linked = [], []
        for r, target in zip(rel.iter_relocations() if rel else [], HELPER_SLOTS[addr], strict=True):
            off = r["r_offset"]
            name = obj.get_section_by_name(".symtab").get_symbol(r["r_info_sym"]).name
            if target in VTABLES or target == FORMAT:
                kind = 2
                slot = dyn[target+24] if target in VTABLES else None
                linked.append(literal(name, target, slot))
                if slot is not None:
                    rejected(literal, name, target, slot+1)
            elif target == EXPECTED:
                kind = 2
                check("Expected" in name and "Display3fmt" in name, "helper Display")
            elif target in CALL:
                kind = 4
                check(CALL[target] in name, "helper call")
            else:
                kind = 9
                check(GOT[target][1] in name if target in GOT else name == imports[COPY], "helper GOT")
            check(r["r_info_type"] == kind and r["r_addend"] == -4, "helper operand")
            destination(raw, addr, off, target)
            masks.append(dict(offset=off, width=4, kind=kind, addend=-4))
        metrics = compare(body, raw, masks)
        check(metrics["relocation_qualified"], "helper body")
        extra = unwind(obj, fn, index[addr], data) if index[addr]["lsda"] is not None else {}
        helpers[addr] = dict(**index[addr], **metrics, **extra, source_hex=body.hex(),
                             slots=HELPER_SLOTS[addr], relocations=masks, data=linked)

    with LEDGER.open() as f:
        ledger = {int(r["start_va"], 16): r for r in csv.DictReader(f, delimiter="\t")}
    records, blob = [], b""
    for a in selected:
        slots = SLOTS[a]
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
            elif dest in VTABLES or dest in (LOCATION, FORMAT):
                check(kind == 2 and label.startswith("anon."), "PC32 data")
                slot = None if dest == FORMAT else dyn[dest + (24 if dest in VTABLES else 0)]
                edge["data"] = literal(label, dest, slot)
                edge["symbol"] = "anonymous data"
                if slot is not None:
                    rejected(literal, label, dest, slot+1)
            elif dest == EXPECTED:
                check(kind == 2 and "Expected" in label and "Display3fmt" in label, "Display")
            else:
                check(kind == 4 and CALL[dest] in label and (dest in index or dest == RESUME), "call")
                if dest in index:
                    edge["callee_end"] = index[dest]["end"]
            if dest in HELPER_SLOTS:
                helper(label, dest)
            edge["symbol"] = edge["symbol"].split(".llvm.")[0]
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
        for pos in range(len(raw)):
            if not any(m["offset"] <= pos < m["offset"]+4 for m in masks):
                bad = bytearray(raw)
                bad[pos] ^= 1
                check(not compare(body, bad, masks)["relocation_qualified"], "unmasked corruption")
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
    return dict(records=records, helpers=list(helpers.values())), blob


def build_delta(records, bodies_sha, census_sha):
    base = HERE.relative_to(ROOT)
    code, evidence = [str(base / f) for f in ("bodies.bin", "census.json")]
    windows = []
    for i, r in enumerate(records):
        check(r["relocation_qualified"], "unqualified")
        check(len(r["target_body_sha256"]) == 64 and all(c in "0123456789abcdef" for c in r["target_body_sha256"]), "malformed sha256")
        name, _, owner, size, *_ = TYPES[r["start"]]
        windows.append(dict(id=WINDOW_PREFIX + format(r["start"], "x"),
                            label="serde_core VecVisitor::visit_seq rmp-serde copied byte " + r["access"] +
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
    parser.add_argument("--target-dir", type=Path, default=ROOT/"work/evm-byte-visitors-deps")
    args = parser.parse_args()
    data = (ROOT/"artifacts/node/115/hl-node").read_bytes()
    check(sha(data) == DIGEST, "wrong target")
    version = subprocess.check_output(["rustc", "+1.95.0", "-Vv"], text=True)
    check("59807616e1fa2540724bfbac14d7976d7e4a3860" in version, "wrong compiler")
    out = args.target_dir.resolve()
    subprocess.run(CARGO.split() + ["--target-dir", out], cwd=HARNESS,
                   env=dict(os.environ, RUSTFLAGS=FLAGS), check=True)
    doc = dict(records=[], helpers=[])
    blob = b""
    count = 0
    for probe, flags, targets in (("probe.rs", RUST, [AUTH, HEADER]), ("log/probe.rs", LOG_RUST, [LOG])):
        objects = build(out/"release/deps", probe, flags)
        check(objects and objects == build(out/"release/deps", probe, flags), "object reproducibility")
        count += len(objects)
        part, section = analyze(objects, data, targets)
        for record in part["records"]:
            record["source_offset"] += len(blob)
            record["probe"] = probe
        doc["records"].extend(part["records"])
        doc["helpers"].extend(part["helpers"])
        blob += section
    files = [HERE/"probe.rs", HERE/"log/probe.rs", HERE/"root.rs", HELPERS, VISITORS, BYTES_SRC, HARNESS/"Cargo.lock", HARNESS/"Cargo.toml"]
    doc.update(target_sha256=DIGEST, compiler=version, cargo=CARGO, rustflags=FLAGS,
               rustc=RUST, log_rustc=LOG_RUST, rustc_bytes=BYTES_FLAGS, lib=LIB, bin=BIN, builds=2,
               inputs={str(p.relative_to(ROOT)): sha(p.read_bytes()) for p in files})
    for name, payload in (("bodies.bin", blob), ("census.json", (json.dumps(doc, indent=2)+"\n").encode())):
        if args.generate:
            (HERE/name).write_bytes(payload)
        check((HERE/name).read_bytes() == payload, "stale "+name)
    print("RE-001 #3929 #115", DIGEST)
    print("identical probe objects across two builds", count)
    for r in doc["records"]:
        print(hex(r["start"]), r["access"], r["raw_equal_bytes"], "/", r["bytes"], "raw equal,",
              len(r["relocations"]), "RELA, outside equal", r["bytes"]-4*len(r["relocations"]),
              "shape count", len(r["matching_shapes"]))
    print("passed opcode, truncation, LSDA, CFI and 42 operand redirects, vtable and location controls")
    for h in doc["helpers"]:
        print("support", hex(h["start"]), h["raw_equal_bytes"], "/", h["bytes"], "raw equal")
    if args.register:
        register_visitors()
