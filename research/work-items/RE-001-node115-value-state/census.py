"""Static #115 RE-001 comparison of three vote drop layouts and their helper graphs."""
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

WINDOW_PREFIX = "node115-value-state-drop-"
DIGEST = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
HARNESS = ROOT / "research/work-items" / "RE-001-node115-upper-struct-drop-glue/harness"
CARGO = "cargo +1.95.0 build -j4 --locked --offline --release -p tikv-jemallocator"
BUILD = ("rustc +1.95.0 --edition=2024 -O -Ccodegen-units=2 -Coverflow-checks=yes "
         "-Clto=thin -Clinker=true -Csave-temps")
TRACKER = BUILD.replace("units=2", "units=16") + " -Cllvm-args=-import-instr-limit=70"
# Root, cleanup target, number of direct edges, layout
CASES = [
    (0x188C0F0, 0x187DB30, 8, "Wide"),
    (0x1DA2280, 0x1D96C80, 6, "Wide"),
    (0x242FEE0, 0x242A680, 6, "Wide"),
    (0x24ADCC0, 0x24AB180, 12, "Wide"),
    (0x1888AC0, 0x187AB20, 6, "Narrow"),
    (0x1C5E710, 0x1C5E4A0, 10, "Votes"),
    (0x24B4BF0, 0x24B4BC0, 8, "Votes"),
    (0x2781C40, 0x2781810, 4, "Votes"),
]
# Wide copies landed independently in 75730c9450. Retain only as controls.
REGISTER = [va for va, _, _, tag in CASES if tag != "Wide"]
FREE, PANIC, UNWRAP, RESUME = 0x64df4a0, 0x64df4c0, 0x64df830, 0x63f0a50
TREES = {"Wide": (0x24444F0, 0x2477960), "Narrow": (0x244BE40, 0x24726C0)}
LOCATIONS = (0x642fba8, 0x642fc20)


def build(tmp, deps, command, probe):
    out = Path(tmp)
    jem, = deps.glob("libtikv_jemallocator-*.rlib")
    subprocess.run(command.split() + ["-L", f"dependency={deps}", "--extern",
                   f"tikv_jemallocator={jem}", str(HERE.relative_to(ROOT)/probe),
                   "--out-dir", tmp], cwd=ROOT, check=True)
    functions = {}
    sizes = (39, 180, 194, 342, 845) if command == TRACKER else (43, 276, 845, 938)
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
    check(lsda.name == ".gcc_except_table." + sym.name and len(lsda.data()) == {276: 36, 342: 52}[sym["st_size"]],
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
    gaps = {}

    def tracker_child(name, va):
        elf = ELFFile(BytesIO(objects[name]))
        sym, = elf.get_section_by_name(".symtab").get_symbol_by_name(name)
        sec = elf.get_section(sym["st_shndx"])
        code = sec.data()
        check(len(code) == sym["st_size"] and not sym["st_value"], "full child symbol")
        frame = index[va]
        raw = read(va, frame["end"] - va)
        table = elf.get_section_by_name(".rela"+sec.name)
        masks = []
        for r in table.iter_relocations():
            check(r["r_info_type"] in (2, 4, 9) and r["r_addend"] == -4, "child relocation")
            masks.append(dict(offset=r["r_offset"], width=4, kind=r["r_info_type"], addend=-4))
        metrics = compare(code, raw, masks) if len(code) == len(raw) else None
        gaps[va] = dict(**frame, name=name, source_bytes=len(code), source_body_sha256=sha(code),
                        target_body_sha256=sha(raw), relocations=masks, comparison=metrics)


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
            elif target in LOCATIONS:
                check(kind == 2, "PC32")
                edge["location"] = location(elf, label, target)
            else:
                check(kind == 4 and body[off-1] in (0xe8, 0xe9), "PLT32")
                if target == RESUME:
                    check(label == "_Unwind_Resume", "unwind call")
                else:
                    child = label.removeprefix(".text.")
                    if target in (0x2478840, 0x24af0b0, 0x2474d20):
                        check(("State" if target == 0x24af0b0 else "BTreeMap") in child, "tracker child")
                        if target not in gaps:
                            tracker_child(child, target)
                        check(gaps[target]["name"] == child, "tracker binding")
                        child_edges = None
                    elif target in (TREES["Wide"][0], TREES["Narrow"][0]):
                        check("10dying_next" in child, "iterator")
                        child_edges = [FREE]*4+[LOCATIONS[0], UNWRAP, LOCATIONS[1], UNWRAP]
                    elif target in (TREES["Wide"][1], TREES["Narrow"][1]):
                        check("BTreeMap" in child, "tree drop")
                        child_edges = [FREE]*4+[LOCATIONS[0], UNWRAP]
                    else:
                        case, = [c for c in CASES if c[1] == target]
                        check("L1Map" in child, "map cleanup")
                        child_edges = [0x2474d20 if case[3] == "Votes" else TREES[case[3]][1], FREE]
                    if child_edges and target not in helpers:
                        helpers[target] = verify(child, target, child_edges)[0]
                    check(not child_edges or helpers[target]["name"] == child, "inconsistent child binding")
            masks.append(dict(offset=off, width=4, kind=kind, addend=-4))
            edges.append(edge)
        metrics = compare(body, raw, masks)
        check(metrics["relocation_qualified"], "non-relocation difference")
        record = dict(**frame, name=name, source_body_sha256=sha(body), target_body_sha256=sha(raw),
                      relocations=masks, edges=edges, **metrics)
        if len(body) in (276, 342):
            record.update(unwind(elf, sym, frame, data))
        return record, body, raw

    records, blob = [], b""
    for va, cleanup, count, tag in CASES:
        objects = builds[tag == "Votes"]
        name, = [n for n in objects if "probe.."+tag+"$GT$" in n]
        if tag == "Votes":
            slots = [FREE, 0x2478840, 0x24af0b0, 0x24af0b0, FREE, 0x2474d20,
                     FREE, 0x24af0b0, FREE, PANIC, cleanup, RESUME, PANIC]
        else:
            slots = [FREE, *TREES[tag], FREE, cleanup, RESUME, PANIC]
        record, body, raw = verify(name, va, slots)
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
    check(len(blob) == 894 and len(helpers) == 12 and len(gaps) == 3, "distinct layouts and children")
    check(not compare(blob[:276],blob[276:552],records[0]["relocations"])["relocation_qualified"],
          "stride control")
    fields = []
    for caller, root, vks, hvs in [(0x195D870, 0x188C0F0, 0x195E07E, 0x195E3B7),
                                    (0x198FA70, 0x1888AC0, 0x1990266, 0x1990546)]:
        rec, = [r for r in records if r["start"] == root]
        check(sum(c["caller"] == caller for c in rec["callers"]) == 3, "decoder calls")
        for site, key, addr in [(vks, b"vks", 0x5CBB8C), (hvs, b"hvs", 0x5CBB8F)]:
            ins = read(site, 7)
            check(caller <= site < index[caller]["end"] and ins[:2] == b"\x48\x8d"
                  and ins[2] & 0xc7 == 5 and rel32(ins, site, 3) == addr
                  and read(addr, 3) == key, "decoder field")
            fields.append(dict(caller=caller, site=site, instruction=ins.hex(),
                               address=addr, key=key.decode(), drop=root))
    check(any(c["caller"] == 0x2823750 and c["site"] == 0x28237a2
              for c in records[-1]["callers"]), "vote map edge")
    check(read(0x2823794, 14) == bytes.fromhex("498d beb0000000 4d8d ae30010000"), "vote row offsets")
    return blob, records, list(helpers.values()), fields, list(gaps.values())


def build_delta(records, bodies_sha, census_sha):
    base = HERE.relative_to(ROOT)
    code, evidence = [str(base / f) for f in ("bodies.bin", "census.json")]
    windows = []
    for i, r in enumerate(records):
        if r["start"] not in REGISTER:
            continue
        check(r["relocation_qualified"], "unqualified")
        windows.append(dict(id=WINDOW_PREFIX + format(r["start"], "x"),
                            label="core drop_in_place, 128-byte vote tracker layout" if CASES[i][3] == "Votes"
                            else "core drop_in_place, ValueState layout (L1Map strides %s)" %
                                  ("104 and 72" if CASES[i][3] == "Wide" else "32 and 20"),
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
    builds = []
    for command, probe in [(BUILD, "probe.rs"), (TRACKER, "tracker/probe.rs")]:
        with tempfile.TemporaryDirectory(dir=ROOT/"work") as one, tempfile.TemporaryDirectory(dir=ROOT/"work") as two:
            objects = build(one, deps/"release/deps", command, probe)
            check(objects == build(two, deps/"release/deps", command, probe), "nondeterministic objects")
            builds.append(objects)
    blob, results, helpers, fields, gaps = analyze(data, builds)
    files = [HERE/"probe.rs", HERE/"tracker/probe.rs",ROOT/"src/node115-base/src/l1_map.rs", HARNESS/"Cargo.lock", HARNESS/"Cargo.toml"]
    doc = dict(target_sha256=DIGEST, command=BUILD, tracker_command=TRACKER, cargo=CARGO, compiler=version, builds=2,
               inputs={str(f.relative_to(ROOT)):sha(f.read_bytes()) for f in files},
               records=results, helpers=helpers, decoder_keys=fields, tracker_gaps=gaps)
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
    for g in gaps:
        print(hex(g["start"]), g["source_bytes"], "vs", g["end"] - g["start"],
              "non-relocation differences", len(g["comparison"]["non_relocation_difference_offsets"])
              if g["comparison"] else "extent mismatch")
    print("opcode, short symbol, stride and all 74 redirect controls passed")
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
