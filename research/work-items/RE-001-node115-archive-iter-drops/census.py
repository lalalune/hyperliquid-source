"""Static #115 RE-001 comparison of archive iterator destruction and its helpers."""
import argparse
import hashlib
from io import BytesIO
import json
import re
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

import capstone
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from byte_progress import compare
from fde_extents import eh_frame_records

WINDOW_PREFIX = "node115-archive-iter-drop-"
DIGEST = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
HARNESS = ROOT / "research/work-items" / "RE-001-node115-upper-struct-drop-glue/harness"
CARGO = "cargo +1.95.0 build -j4 --locked --offline --release -p tikv-jemallocator"
BUILD = ("rustc +1.95.0 --edition=2024 -O -Ccodegen-units=2 -Coverflow-checks=yes "
         "-Clto=thin -Clinker=true -Csave-temps")
REGISTER = [0x282b1d0]
ADVANCE, TREE = 0x244c1f0, 0x2483990
SLICE, PAIR, GUARD, ROW = 0x24abca0, 0x24ab500, 0x2434c60, 0x277b6d0
FREE, PANIC, RESUME, UNWRAP = 0x64df4a0, 0x64df4c0, 0x63f0a50, 0x64df830
FRONT, END = 0x642fba8, 0x642fc20


def build(tmp, deps, command, probe):
    out = Path(tmp)
    jem, = deps.glob("libtikv_jemallocator-*.rlib")
    subprocess.run(command.split() + ["-L", f"dependency={deps}", "--extern",
                   f"tikv_jemallocator={jem}", str(HERE.relative_to(ROOT)/probe),
                   "--out-dir", tmp], cwd=ROOT, check=True)
    functions = {}
    sizes = (502, 298, 231, 209, 186, 118, 938, 958)
    for path in out.glob("probe.probe.*.rcgu.o"):
        obj = path.read_bytes()
        elf = ELFFile(BytesIO(obj))
        for sym in elf.get_section_by_name(".symtab").iter_symbols():
            if sym.name.startswith("_ZN") and sym["st_info"]["type"] == "STT_FUNC" and sym["st_size"] in sizes:
                check(sym.name not in functions, "duplicate function "+sym.name)
                functions[sym.name] = obj

    return functions

def sha(data):
    return hashlib.sha256(data).hexdigest()


def check(ok, reason):
    if not ok:
        raise ValueError(reason)


def rel32(raw, start, offset):
    return start + offset + 4 + struct.unpack_from("<i", raw, offset)[0]


def frame_at(data, pos):
    return data[pos:pos + 4 + struct.unpack_from("<I", data, pos)[0]]


def destination(raw, start, off, expected):
    address = rel32(raw, start, off)
    check(address == expected, "redirected operand")
    return address


def incoming(text, base, va, frames):
    # Check candidates against instruction boundaries from the caller FDE.
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    refs = []
    for match in re.finditer(rb"[\xe8\xe9]", text):
        i = match.start()
        if i + 5 > len(text):
            break
        if rel32(text, base, i+1) == va:
            site = base+i
            f, = [f for f in frames if f["start"] <= site < f["end"]]
            code = text[f["start"]-base:i+5]
            last = list(md.disasm(code, f["start"]))[-1]
            check(last.address == site and last.mnemonic in ("call","jmp"), "caller alignment")
            refs.append(dict(site=site, caller=f["start"], opcode=last.mnemonic, call_hex=last.bytes.hex()))
    return refs


def twins(text, base, body, masks, frames):
    matches = []
    for f in frames:
        if f["end"] - f["start"] != len(body):
            continue
        at = f["start"]
        raw = text[at-base:at-base+len(body)]
        if compare(body, raw, masks)["relocation_qualified"]:
            matches.append(dict(start=at, slots=[rel32(raw, at, m["offset"]) for m in masks]))
    return matches


def unwind(elf, sym, frame, data):
    tab = elf.get_section_by_name(".symtab")
    reloc = elf.get_section_by_name(".rela.eh_frame")
    refs = {r["r_offset"]: tab.get_symbol(r["r_info_sym"])["st_shndx"]
            for r in reloc.iter_relocations() if r["r_info_type"] == 2 and r["r_addend"] == 0}
    off, = [p for p, idx in refs.items() if idx == sym["st_shndx"]]
    src = frame_at(elf.get_section_by_name(".eh_frame").data(), off-8)
    dst = frame_at(data, frame["fde"])
    lsda = elf.get_section(refs[off+9])
    check(lsda.name == ".gcc_except_table." + sym.name and len(lsda.data()) == {502:52, 298:40, 231:44, 209:36, 186:36, 118:28, 938:20}[sym["st_size"]],
          "LSDA reference")
    pos = frame["lsda"]
    check(data[pos:pos+len(lsda.data())] == lsda.data(), "exception table")
    check(src[12:17] == dst[12:17] == struct.pack("<IB",sym["st_size"],4)
          and src[21:].rstrip(b"\0") == dst[21:].rstrip(b"\0"), "CFI program")
    return dict(object_frame=src.hex(), target_frame=dst.hex(), lsda_hex=lsda.data().hex())


def location(elf, sym, target, read, dyn):
    # Resolve the Location's absolute pointer through both sets of relocations.
    sec = elf.get_section(sym["st_shndx"])
    payload = sec.data()
    check(len(payload) == 24 and payload == read(target, 24), "Location fields")
    _, length, line, column = struct.unpack("<QQII", payload)
    check((line, column) == {FRONT: (600, 48), END: (198, 39)}[target], "navigate.rs coordinates")
    table = elf.get_section_by_name(".rela" + sec.name)
    r, = table.iter_relocations()
    check(r["r_offset"] == 0 and r["r_info_type"] == 1, "absolute path relocation")
    sym = elf.get_section_by_name(".symtab").get_symbol(r["r_info_sym"])
    off = sym["st_value"] + r["r_addend"]
    path = elf.get_section(sym["st_shndx"]).data()[off:off+length]
    check(path == read(dyn[target], length) and path.endswith(b"/alloc/src/collections/btree/navigate.rs"),
          "panic source")
    return dict(location_hex=payload.hex(), path=path.decode(), path_address=dyn[target])


def analyze(data, objects, units):
    _, frames = eh_frame_records(data)
    index = {f["start"]: f for f in frames}
    node = ELFFile(BytesIO(data))
    section = node.get_section_by_name(".text")
    text, base = section.data(), section["sh_addr"]

    def read(va, size):
        offset, = node.address_offsets(va)
        return data[offset:offset+size]

    dyn = {a: v for a, typ, v in struct.iter_unpack("<QQq", node.get_section_by_name(".rela.dyn").data())
           if typ == 8}
    got = {FREE: 0x635de30, PANIC: 0x1680cab, UNWRAP: 0x1680c10}
    check(all(dyn[a] == dst for a, dst in got.items()), "GOT bindings")
    stub = read(RESUME, 6)
    slot = rel32(stub, RESUME, 2)
    plt, = [r for r in node.get_section_by_name(".rela.plt").iter_relocations()
            if r["r_offset"] == slot and r["r_info_type"] == 7]
    check(stub[:2] == b"\xff\x25" and node.get_section_by_name(".dynsym").get_symbol(
          plt["r_info_sym"]).name == "_Unwind_Resume", "unwind import")

    helpers = {}
    root, = REGISTER
    slots = [FREE, TREE, SLICE, SLICE, FREE, SLICE, FREE, PANIC, ROW, FREE, RESUME, PANIC]
    children = {
        ADVANCE: ("dying_next", [FREE]*4 + [FRONT, UNWRAP, END, UNWRAP]),
        TREE: ("IntoIter", [ADVANCE, ADVANCE, GUARD, RESUME, PANIC, PANIC]),
        GUARD: ("DropGuard", [ADVANCE, ADVANCE, RESUME, PANIC]),
        SLICE: ("drop_in_place", [PAIR, RESUME, PANIC, PANIC]),
        PAIR: ("drop_in_place", [RESUME, PANIC]),
        ROW: ("Choice", [TREE, SLICE, SLICE, FREE, SLICE, FREE, RESUME, PANIC]),
    }

    def verify(name, va, expected):
        elf = ELFFile(BytesIO(objects[name]))
        syms = elf.get_section_by_name(".symtab")
        sym, = syms.get_symbol_by_name(name)
        idx = sym["st_shndx"]
        sec = elf.get_section(idx)
        body = sec.data()
        frame = index[va]
        if va == ADVANCE and units == 16:
            check(len(body) == sym["st_size"] == 958 and frame["end"] - va == 938,
                  "expected navigation mismatch")
            return dict(**frame, name=name, source_body_sha256=sha(body),
                        target_body_sha256=sha(read(va, 938)), source_length=len(body),
                        comparison_mode="extent-mismatch"), body, read(va, 938)
        check(sec.name == ".text."+name and sym["st_value"] == 0 and
              len(body) == sym["st_size"] == frame["end"] - va, "complete FDE and symbol")
        raw = read(va, len(body))
        table, = [s for s in elf.iter_sections()
                  if s["sh_type"] in ("SHT_RELA","SHT_REL") and s["sh_info"] == idx]
        masks, edges = [], []
        for r, target in zip(table.iter_relocations(), expected, strict=True):
            off, kind = r["r_offset"], r["r_info_type"]
            symbol = syms.get_symbol(r["r_info_sym"])
            label = symbol.name or elf.get_section(symbol["st_shndx"]).name
            check(r["r_addend"] == -4 and body[off:off+4] == bytes(4), "object field")
            masks.append(dict(offset=off, width=4, kind=kind, addend=-4))
            if units == 2 and va == root:
                # This negative control has shifted instructions. Its RELA
                # offsets cannot be used to decode any target references.
                if target == ROW:
                    row = label.removeprefix(".text.")
                    helpers[ROW] = verify(row, ROW, children[ROW][1])[0]
                continue
            dest = destination(raw, va, off, target)
            edge = dict(symbol=label, operand=va+off, destination=dest,
                        target_field=raw[off:off+4].hex())
            if target in got:
                check(kind == 9 and label.endswith({FREE:"_rjem_sdallocx", PANIC:"panic_in_cleanup", UNWRAP:"unwrap_failed"}[target]),
                      "GOT symbol")
                edge["points_to"] = got[target]
            elif target in (FRONT, END):
                check(kind == 2 and symbol["st_value"] == 0, "Location PC32")
                edge.update(location(elf, symbol, target, read, dyn))
            else:
                check(kind == 4 and body[off-1] in (0xe8, 0xe9), "PLT32")
                if target == RESUME:
                    check(label == "_Unwind_Resume", "unwind call")
                else:
                    child = label.removeprefix(".text.")
                    hint, child_edges = children[target]
                    check(hint in child, "child selection")
                    if target not in helpers:
                        helpers[target] = verify(child, target, child_edges)[0]
                    check(helpers[target]["name"] == child, "inconsistent child binding")
            edges.append(edge)
        metrics = compare(body, raw, masks)
        negative = units == 2 and va == root
        check(metrics["relocation_qualified"] != negative, f"unexpected comparison at {va:#x}")
        record = dict(**frame, name=name, source_body_sha256=sha(body), target_body_sha256=sha(raw),
                      relocations=masks, edges=edges, **metrics)
        if not negative:
            record.update(unwind(elf, sym, frame, data))
        return record, body, raw

    def controls(record, body, raw, slots):
        va = record["start"]
        masks = record["relocations"]
        check(not compare(bytes([body[0]^1])+body[1:],raw,masks)["relocation_qualified"],
              "opcode control")
        try:
            compare(body[:-1],raw,masks)
        except ValueError:
            pass
        else:
            raise ValueError("truncated symbol accepted")
        for field, dest in zip(masks, slots, strict=True):
            pos = field["offset"]
            bad = bytearray(raw)
            bad[pos] ^= 1
            check(compare(body,bad,masks)["relocation_qualified"], "redirect control")
            try:
                destination(bad,va,pos,dest)
            except ValueError:
                continue
            raise ValueError("accepted redirected reference")
        copies = twins(text, base, body, masks, frames)
        check(any(c["start"] == va and c["slots"] == slots for c in copies), "self match")
        record.update(callers=incoming(text, base, va, frames), masked_fde_matches=copies)

    name, = [n for n in objects if "vec..into_iter..IntoIter" in n]
    record, body, raw = verify(name, root, slots)
    if units == 16:
        check("ops..drop..Drop" in name, "expected alloc Drop implementation")
        controls(record, body, raw, slots)
        check(record["lsda"] == 0x23e14c and record["end"] == 0x282b3c6, "S3 bounds")
        copies = record["masked_fde_matches"]
        check([c["start"] for c in copies] == [root, 0x3d61140] and
              [c["start"] for c in copies if c["slots"] == slots] == [root],
              "twin exclusion")
        elf = ELFFile(BytesIO(objects[name]))
        sym, = elf.get_section_by_name(".symtab").get_symbol_by_name(name)
        damaged = bytearray(data)
        for at, error in [(record["lsda"], "exception table"), (record["fde"] + 21, "CFI program")]:
            damaged[at] ^= 1
            try:
                unwind(elf, sym, record, damaged)
            except ValueError as exc:
                check(str(exc) == error, "unexpected metadata rejection")
            else:
                raise ValueError("accepted damaged metadata")
            damaged[at] ^= 1
        check([(r["caller"], r["site"]) for r in record["callers"]] ==
              [(0x1c5c2e0, 0x1c5c2f2), (0x22c4f20, 0x22c4fd2), (0x22c4f20, 0x22c506d)],
              "incoming calls")
    else:
        check(len(record["non_relocation_difference_offsets"]) == 74, "two-unit control")
    check(set(helpers) == set(children), "helper graph")
    record["units"] = units
    return body, record, list(helpers.values())


def build_delta(records, bodies_sha, census_sha):
    base = HERE.relative_to(ROOT)
    code, evidence = [str(base / f) for f in ("bodies.bin", "census.json")]
    windows = []
    for i, r in enumerate(records):
        if r["start"] not in REGISTER:
            continue
        check(r["relocation_qualified"], "unqualified")
        if r["source_offset"] < 0:
            raise ValueError("negative source offset: %r" % (r["source_offset"],))
        windows.append(dict(id=WINDOW_PREFIX + format(r["start"], "x"),
                            label="alloc Vec IntoIter Drop over 56-byte nested map rows with 88-byte callback pairs",
                            component="foundation", dependency="rust-alloc", target="node115", start=r["start"], end=r["end"],
                            target_body_sha256=r["target_body_sha256"],
                            source=dict(path=code, offset=r["source_offset"], length=r["bytes"],
                                        encoding="binary", body_sha256=r["source_body_sha256"]),
                            source_kind="sysroot-crate rebuild",
                            boundary_basis="Complete #115 FDE and rustc STT_FUNC with corresponding CFI",
                            evidence=evidence,
                            relocations=dict(path=evidence, pointer=["records", i, "relocations"])))
    return dict(windows=windows, evidence_sha256={code: bodies_sha, evidence: census_sha})


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--generate", action="store_true")
    parser.add_argument("--register", action="store_true")
    parser.add_argument("--target-dir", type=Path, default=ROOT/"work/genesis-drop-deps")
    args = parser.parse_args()
    data = (ROOT / "artifacts/node/115/hl-node").read_bytes()
    check(sha(data) == DIGEST, "node #115 digest")
    version = subprocess.check_output(["rustc", "+1.95.0", "-Vv"], text=True)
    check("59807616e1fa2540724bfbac14d7976d7e4a3860" in version, "compiler")
    deps = args.target_dir.resolve()
    subprocess.run(CARGO.split()+["--target-dir",deps],cwd=HARNESS,check=True)
    results, probes, blob = [], [], b""
    for units in (16, 2):
        cmd = BUILD.replace("units=2", "units=" + str(units))
        with tempfile.TemporaryDirectory(dir=ROOT/"work") as one, tempfile.TemporaryDirectory(dir=ROOT/"work") as two:
            objects = build(one, deps/"release/deps", cmd, "probe.rs")
            check(objects == build(two, deps/"release/deps", cmd, "probe.rs"), "nondeterministic objects")
        body, record, helpers = analyze(data, objects, units)
        record["source_offset"] = len(blob)
        blob += body
        if units == 16:
            results.append(record)
        probes.append(dict(units=units, command=cmd, helpers=helpers,
                           negative_root=record if units == 2 else None))
        for r in [record]+helpers:
            if "comparison_mode" in r:
                print(units, hex(r["start"]), "source", r["source_length"], "target", r["end"]-r["start"])
                continue
            print(units, hex(r["start"]), r["raw_equal_bytes"], "/", r["bytes"], "raw equal,",
                  len(r["relocations"]), "fields, non-relocation differences",
                  len(r["non_relocation_difference_offsets"]))
    files = [HERE/"probe.rs", HARNESS/"Cargo.lock", HARNESS/"Cargo.toml"]
    doc = dict(target_sha256=DIGEST, cargo=CARGO, compiler=version, builds=2,
               inputs={str(f.relative_to(ROOT)):sha(f.read_bytes()) for f in files},
               records=results, probes=probes)
    for name, payload in (("bodies.bin", blob), ("census.json", (json.dumps(doc, indent=2)+"\n").encode())):
        path = HERE / name
        if args.generate:
            path.write_bytes(payload)
        check(path.read_bytes() == payload, "stale " + name)
    print("RE-001 #115", DIGEST, "two identical builds per probe")
    print("opcode, truncation, CFI, LSDA, twin, two-unit mismatch and all 12 root redirect controls passed")
    if args.register:
        from register_census_delta import register
        register(HERE)
        root = ROOT/"research/byte-windows.json"
        path = ROOT/"research/byte-windows/dep-rust-alloc-02.json"
        reg, shard = [json.loads(p.read_bytes()) for p in (root, path)]
        rows = reg["windows"][-len(REGISTER):]
        check([w["id"] for w in rows] == [WINDOW_PREFIX + format(a, "x") for a in REGISTER],
              "unexpected registration")
        check(str(path.relative_to(ROOT)) in reg["shards"], "missing shard")
        shard["windows"].extend(rows)
        del reg["windows"][-len(REGISTER):]
        for file, payload in ((root,reg),(path,shard)):
            file.write_text(json.dumps(payload, separators=(",", ":")) + "\n")
