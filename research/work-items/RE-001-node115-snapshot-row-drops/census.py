"""Static #115 RE-001 comparison of snapshot row drops and their helper graphs."""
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

WINDOW_PREFIX = "node115-snapshot-row-drop-"
DIGEST = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
HARNESS = ROOT / "research/work-items" / "RE-001-node115-upper-struct-drop-glue/harness"
CARGO = "cargo +1.95.0 build -j4 --locked --offline --release -p tikv-jemallocator"
BUILD = ("rustc +1.95.0 --edition=2024 -O -Ccodegen-units=4 -Coverflow-checks=yes "
           "-Clto=thin -Clinker=true -Csave-temps")
CONTROL = BUILD.replace("units=4", "units=16")
CASES = [
    (0x1C5E2E0, 4, "Choice"),
    (0x24389B0, 2, "Choice"),
    (0x2312E20, 3, "Entry"),
    (0x24B66C0, 6, "Entry"),
]
REGISTER = [va for va, _, _ in CASES]
FREE, PANIC, UNWRAP, RESUME = 0x64df4a0, 0x64df4c0, 0x64df830, 0x63f0a50
TREE, ROW, LOCATION = 0x2474870, 0x230e5c0, 0x642fba8


def build(tmp, deps, command, probe):
    out = Path(tmp)
    jem, = deps.glob("libtikv_jemallocator-*.rlib")
    subprocess.run(command.split() + ["-L", f"dependency={deps}", "--extern",
                   f"tikv_jemallocator={jem}", str(HERE.relative_to(ROOT)/probe),
                   "--out-dir", tmp], cwd=ROOT, check=True)
    functions = {}
    sizes = (39, 252, 268, 845)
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
    check(lsda.name == ".gcc_except_table." + sym.name and len(lsda.data()) == 32,
          "LSDA reference")
    pos = frame["lsda"]
    check(data[pos:pos+len(lsda.data())] == lsda.data(), "exception table")
    check(src[12:17] == dst[12:17] == struct.pack("<IB",sym["st_size"],4)
          and src[21:].rstrip(b"\0") == dst[21:].rstrip(b"\0"), "CFI program")
    return dict(object_frame=src.hex(), target_frame=dst.hex(), lsda_hex=lsda.data().hex())


def analyze(data, builds):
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

    def location(elf, name, va):
        section = elf.get_section_by_name(name)
        row, = elf.get_section_by_name(".rela"+name).iter_relocations()
        path = elf.get_section(elf.get_section_by_name(".symtab").get_symbol(
            row["r_info_sym"])["st_shndx"]).data()
        n, line, col = struct.unpack("<QII", section.data()[8:])
        check(row["r_offset"] == row["r_addend"] == 0 and row["r_info_type"] == 1
              and path[:n] == read(dyn[va], n) and path[:n].endswith(b"alloc/src/collections/btree/navigate.rs")
              and read(va+8,16) == section.data()[8:], "panic location")
        return [path[:n].decode(), line, col]

    helpers = {}

    def verify(name, va, expected):
        elf = ELFFile(BytesIO(objects[name]))
        syms = elf.get_section_by_name(".symtab")
        sym, = syms.get_symbol_by_name(name)
        idx = sym["st_shndx"]
        sec = elf.get_section(idx)
        body = sec.data()
        frame = index[va]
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
            dest = destination(raw, va, off, target)
            edge = dict(symbol=label, operand=va+off, destination=dest,
                        target_field=raw[off:off+4].hex())
            if target in got:
                check(kind == 9 and label.endswith({FREE:"_rjem_sdallocx", PANIC:"panic_in_cleanup",
                                                    UNWRAP:"unwrap_failed"}[target]), "GOT symbol")
                edge["points_to"] = got[target]
            elif target == LOCATION:
                check(kind == 2, "PC32")
                check(symbol["st_value"] == 0, "location offset")
                edge["location"] = location(elf, elf.get_section(symbol["st_shndx"]).name, target)
            else:
                check(kind == 4 and body[off-1] in (0xe8, 0xe9), "PLT32")
                if target == RESUME:
                    check(label == "_Unwind_Resume", "unwind call")
                else:
                    child = label.removeprefix(".text.")
                    if target == TREE:
                        check("BTreeMap" in child, "tree drop")
                        child_edges = [FREE]*4 + [LOCATION, UNWRAP]
                    else:
                        check(target == ROW and "probe..Row" in child, "row cleanup")
                        child_edges = [TREE, FREE]
                    if target not in helpers:
                        helpers[target] = verify(child, target, child_edges)[0]
                    check(helpers[target]["name"] == child, "inconsistent child binding")
            masks.append(dict(offset=off, width=4, kind=kind, addend=-4))
            edges.append(edge)
        metrics = compare(body, raw, masks)
        if va == TREE and not supplemental:
            check(len(metrics["non_relocation_difference_offsets"]) == 14, "tree ordering residue")
        else:
            check(metrics["relocation_qualified"], f"non-relocation difference at {va:#x}")
        record = dict(**frame, name=name, source_body_sha256=sha(body), target_body_sha256=sha(raw),
                      relocations=masks, edges=edges, **metrics)
        if va in (TREE, ROW):
            record.update(source_hex=body.hex(), target_hex=raw.hex(), codegen_units=3 if supplemental else 4)
        if len(body) == 252:
            record.update(unwind(elf, sym, frame, data))
        return record, body, raw

    supplemental = True
    objects = builds["Tree"]
    tree_name, = [n for n in objects if "BTreeMap" in n]
    supplement = verify(tree_name, TREE, [FREE]*4 + [LOCATION, UNWRAP])[0]
    supplemental = False
    records, blob = [], b""
    for va, count, tag in CASES:
        objects = builds[tag]
        name, = [n for n in objects if "drop_in_place" in n and "probe.."+tag+"$GT$" in n]
        slots = [FREE, FREE, TREE, FREE, ROW, FREE, RESUME, PANIC]
        if tag == "Entry":
            # Confirm identical helper graphs independently for both builds.
            plain = helpers
            helpers = {}
        record, body, raw = verify(name, va, slots)
        if tag == "Entry":
            for addr in (ROW, TREE):
                for key in ("source_body_sha256", "relocations", "target_body_sha256"):
                    check(plain[addr][key] == helpers[addr][key], "different helper graphs")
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
        callers = incoming(text, base, va, frames)
        check(len(callers) == count, f"caller count {va:x} {callers}")
        copies = twins(text, base, body, masks, frames)
        check(any(c["start"] == va and c["slots"] == slots for c in copies), "self match")
        record.update(callers=callers, masked_fde_matches=copies, source_offset=blob.find(body))
        if record["source_offset"] < 0:
            record["source_offset"] = len(blob)
            blob += body
        records.append(record)
    check(len(blob) == 504 and len(helpers) == 2, "layouts and children")
    check(not compare(blob[:252], blob[252:], records[0]["relocations"])["relocation_qualified"],
          "prefix control")
    for i in (0,2):
        a, b = records[i:i+2]
        check(a["source_offset"] == b["source_offset"] and
              a["masked_fde_matches"] == b["masked_fde_matches"] and
              [e["destination"] for e in a["edges"]] == [e["destination"] for e in b["edges"]],
              "shared source destinations")
    evidence = []
    for caller, drop, site, field, code in [
        (0x2433140, 0x24389b0, 0x243317e, 0x2433170, "486b4c241038 488d3c08 4883c708"),
        (0x24af400, 0x24b66c0, 0x24af41d, 0x24af416, "4c8d7750 48ffcb"),
        (0x1cde9f0, 0x1c5e2e0, 0x1cdf6a2, 0x1cdf579, "488d15f0047404"),
    ]:
        rec, = [r for r in records if r["start"] == drop]
        check(any(c["caller"] == caller and c["site"] == site for c in rec["callers"]), "edge")
        raw = bytes.fromhex(code)
        check(caller <= field < site and read(field,len(raw)) == raw, "caller data")
        evidence.append(dict(caller=caller, site=site, drop=drop, field=field, code=code))
    loc = rel32(raw, field, 3)
    size, line, col = struct.unpack("<QII", read(loc+8,16))
    path = read(dyn[loc], size).decode()
    check(loc == 0x641fa70 and path.endswith("/alloc/src/collections/btree/node.rs")
          and (line, col) == (367, 9), "caller panic site")
    evidence[-1].update(location=loc, file=path, line=line, column=col)
    tree = helpers[TREE]
    check(tree["name"] == supplement["name"] and tree["relocations"] == supplement["relocations"]
          and [e["destination"] for e in tree["edges"]] == [e["destination"] for e in supplement["edges"]],
          "different supplemental tree bindings")
    return blob, records, [*helpers.values(), supplement], evidence


def build_delta(records, bodies_sha, census_sha):
    base = HERE.relative_to(ROOT)
    code, evidence = [str(base / f) for f in ("bodies.bin", "census.json")]
    windows = []
    for i, r in enumerate(records):
        if r["start"] not in REGISTER:
            continue
        check(r["relocation_qualified"], "unqualified")
        if r["source_offset"] < 0: raise ValueError("negative source offset")
        windows.append(dict(id=WINDOW_PREFIX + format(r["start"], "x"),
                            label="core drop_in_place, snapshot row layout, " +
                                  ("24-byte prefix" if CASES[i][2] == "Entry" else "no prefix"),
                            component="foundation", dependency="rust-core", target="node115", start=r["start"], end=r["end"],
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
    builds = {}
    controls = {}
    for tag, flag in [("Choice", ""), ("Entry", " --cfg prefixed")]:
        with tempfile.TemporaryDirectory(dir=ROOT/"work") as one, tempfile.TemporaryDirectory(dir=ROOT/"work") as two:
            objects = build(one, deps/"release/deps", BUILD+flag, "probe.rs")
            check(objects == build(two, deps/"release/deps", BUILD+flag, "probe.rs"), "nondeterministic objects")
            builds[tag] = objects
        with tempfile.TemporaryDirectory(dir=ROOT/"work") as tmp:
            control = build(tmp, deps/"release/deps", CONTROL+flag, "probe.rs")
            name, = [n for n in control if "probe.."+tag+"$GT$" in n]
            sym, = ELFFile(BytesIO(control[name])).get_section_by_name(".symtab").get_symbol_by_name(name)
            controls[tag] = sym["st_size"]
            check(controls[tag] == 268, "16 CGU control")
    supplemental = BUILD.replace("units=4", "units=3")
    with tempfile.TemporaryDirectory(dir=ROOT/"work") as one, tempfile.TemporaryDirectory(dir=ROOT/"work") as two:
        objects = build(one, deps/"release/deps", supplemental, "probe.rs")
        check(objects == build(two, deps/"release/deps", supplemental, "probe.rs"), "tree object drift")
        builds["Tree"] = objects
    blob, results, helpers, fields = analyze(data, builds)
    files = [HERE/"probe.rs", ROOT/"src/node115-base/src/l1_map.rs", HARNESS/"Cargo.lock", HARNESS/"Cargo.toml"]
    doc = dict(target_sha256=DIGEST, command=BUILD, entry_flag="--cfg prefixed", cargo=CARGO, compiler=version, builds=2,
               inputs={str(f.relative_to(ROOT)):sha(f.read_bytes()) for f in files},
               records=results, helpers=helpers, caller_evidence=fields, tree_command=supplemental, control_command=CONTROL, control_sizes=controls)
    for name, payload in (("bodies.bin", blob), ("census.json", (json.dumps(doc, indent=2)+"\n").encode())):
        path = HERE / name
        if args.generate:
            path.write_bytes(payload)
        check(path.read_bytes() == payload, "stale " + name)
    print("RE-001 #115", DIGEST, "two identical probe builds")
    for r in results+helpers:
        print(hex(r["start"]), r["raw_equal_bytes"], "/", r["bytes"], "raw equal,",
              len(r["relocations"]), "relocations, non-relocation differences",
              r["non_relocation_difference_offsets"])
    print("16 CGU sizes", controls)
    print("opcode, short symbol, prefix and all 32 root redirect controls passed")
    if args.register:
        from register_census_delta import register
        register(HERE)
        root = ROOT/"research/byte-windows.json"
        path = ROOT/"research/byte-windows/dep-rust-core-02.json"
        reg, shard = [json.loads(p.read_bytes()) for p in (root, path)]
        rows = reg["windows"][-len(REGISTER):]
        check([w["id"] for w in rows] == [WINDOW_PREFIX + format(a, "x") for a in REGISTER],
              "unexpected registration")
        check(str(path.relative_to(ROOT)) in reg["shards"], "missing shard")
        shard["windows"].extend(rows)
        del reg["windows"][-len(REGISTER):]
        for file, payload in ((root,reg),(path,shard)):
            file.write_text(json.dumps(payload, separators=(",", ":")) + "\n")
