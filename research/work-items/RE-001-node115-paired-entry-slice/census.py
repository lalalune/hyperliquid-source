"""RE-001. Paired entry and iterator destruction. Comparison and controls adapted
from RE-001-node115-map-iterator-cleanup/census.py (MIT)."""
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

WINDOW_PREFIX = "node115-paired-entry-slice-"
DIGEST = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
HARNESS = ROOT / "research/work-items" / "RE-001-node115-upper-struct-drop-glue/harness"
CARGO = "cargo +1.95.0 build -j4 --locked --offline --release -p tikv-jemallocator"
BUILD = ("rustc +1.95.0 --edition=2021 -Copt-level=3 -Coverflow-checks=yes "
         "--crate-name=app -Ccodegen-units=4 --emit=obj --crate-type=lib "
         "-Crelocation-model=pic")

VA, END, SLOT, FREE = 0x2776f90, 0x277708c, 0x64df4a0, 0x635de30
REGISTER = [VA, 0x2307f50]


def build(tmp, deps, variant):
    jem, = deps.glob("libtikv_jemallocator-*.rlib")
    flags = ["--cfg", variant] if variant else []
    subprocess.run(BUILD.split() + flags + ["-L", f"dependency={deps}", "--extern",
                   f"tikv_jemallocator={jem}", str(HERE.relative_to(ROOT)/"probe.rs"),
                   "--out-dir", tmp], cwd=ROOT, check=True)
    objects = []
    for path in sorted(Path(tmp).glob("app.app.*.rcgu.o")):
        obj = path.read_bytes()
        tab = ELFFile(BytesIO(obj)).get_section_by_name(".symtab")
        for sym in tab.iter_symbols():
            if sym["st_info"]["type"] == "STT_FUNC" and "drop_in_place$LT$$u5b$app..Item$u5d$$GT$" in sym.name:
                objects.append((sym.name, obj))
    result, = objects
    return result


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

    if frame["lsda"] is not None:
        lsda = elf.get_section(refs[off+9])
        pos = frame["lsda"]
        check(lsda.name == ".gcc_except_table."+sym.name and len(lsda.data()) == 36
              and data[pos:pos+36] == lsda.data(), "pair LSDA")
        check(src[12:17] == dst[12:17] == struct.pack("<IB",249,4)
              and src[21:].rstrip(bytes(1)) == dst[21:].rstrip(bytes(1)), "pair CFI")
        return dict(object_frame=src.hex(), target_frame=dst.hex(), lsda_hex=lsda.data().hex())

    def cfi_matches(left, right):
        return (left[12:17] == right[12:17] == struct.pack("<IB", sym["st_size"], 0)
                and left[17:].rstrip(bytes(1)) == right[17:].rstrip(bytes(1)))
    check(not frame.get("lsda") and cfi_matches(src, dst), "CFI program")
    check(not cfi_matches(src, dst[:17] + bytes([dst[17]^1]) + dst[18:]), "CFI mutation")
    return dict(object_frame=src.hex(), target_frame=dst.hex())


def analyze(data, name, obj, wide):
    _, frames = eh_frame_records(data)
    frame, = [f for f in frames if f["start"] == VA]
    check(frame["end"] == END and frame["fde"] == 0xd56734, "target FDE")
    node = ELFFile(BytesIO(data))
    section = node.get_section_by_name(".text")
    text, base = section.data(), section["sh_addr"]
    raw = text[VA-base:END-base]
    elf = ELFFile(BytesIO(obj))
    tab = elf.get_section_by_name(".symtab")
    sym, = tab.get_symbol_by_name(name)
    idx = sym["st_shndx"]
    sec = elf.get_section(idx)
    body = sec.data()
    check(sec.name == ".text."+name and sym["st_value"] == 0 and
          sym["st_size"] == len(body) == len(raw) == 252, "function bounds")
    table, = [s for s in elf.iter_sections()
              if s["sh_type"] in ("SHT_RELA", "SHT_REL") and s["sh_info"] == idx]
    r, = table.iter_relocations()
    off = r["r_offset"]
    label = tab.get_symbol(r["r_info_sym"]).name
    check((off, r["r_info_type"], r["r_addend"], label) == (43, 9, -4, "_rjem_sdallocx")
          and body[off:off+4] == bytes(4), "allocator reference")
    masks = [dict(offset=off, width=4, kind=9, addend=-4)]
    stats = compare(body, raw, masks)
    record = dict(**frame, **stats, name=name, object_hex=body.hex(),
                  target_body_sha256=sha(raw), source_body_sha256=sha(body), relocations=masks)
    if wide:
        check(not stats["relocation_qualified"] and
              stats["non_relocation_difference_offsets"] == [107, 150, 180, 229], "wide row")
        check(all((body[i], raw[i]) == (6, 5) for i in stats["non_relocation_difference_offsets"]),
              "scale controls")
        return record, body
    check(stats["relocation_qualified"], "non-field difference")
    destination(raw, VA, off, SLOT)
    dyn, = [(kind, dest) for addr, kind, dest in struct.iter_unpack(
        "<QQq", node.get_section_by_name(".rela.dyn").data()) if addr == SLOT]
    check(dyn == (8, FREE), "R_X86_64_RELATIVE binding")
    record.update(unwind(elf, sym, frame, data))
    refs = incoming(text, base, VA, frames)
    sites = {0x2307f50: [0x2307f7d, 0x2307fb9], 0x231be40: [0x231beec, 0x231bf0f],
             0x236c710: [0x236c969, 0x236c9a8], 0x27058e0: [0x2705ae0],
             0x2826700: [0x2826721], 0x2b7ee50: [0x2b7ef00, 0x2b7efb7]}
    check([(r["caller"], r["site"], r["opcode"]) for r in refs] ==
          [(caller, pc, "call") for caller in sites for pc in sites[caller]], "direct callers")
    matches = twins(text, base, body, masks, frames)
    record.update(callers=refs, masked_fde_matches=matches,
                  edge=dict(symbol=label, operand=VA+off, slot=SLOT, kind=dyn[0],
                            destination=dyn[1], target_field=raw[off:off+4].hex()))
    check(matches == [dict(start=VA, slots=[SLOT])], "masked FDE count")
    for i in range(len(raw)):
        bad = bytearray(raw)
        bad[i] ^= 1
        field = off <= i < off+4
        check(compare(body, bad, masks)["relocation_qualified"] == field, "mutation")
        if field:
            try:
                destination(bad, VA, off, SLOT)
            except ValueError:
                continue
            raise ValueError("redirect accepted")
    try:
        compare(body[:-1], raw, masks)
    except ValueError:
        return record, body
    raise ValueError("truncation accepted")


PAIR, SINGLE = 0x2307f50, 0x2826700
RESUME, PANIC = 0x63f0a50, 0x64df4c0
ITER_BUILD = (BUILD.replace("units=4", "units=1") +
              " --cfg iterators -Cllvm-args=-inline-threshold=225 -Cllvm-args=-inline-deferral")
PAIR_BUILD = ITER_BUILD + " -Cllvm-args=-disable-nounwind-inference"


def iter_build(tmp, deps, command):
    jem, = deps.glob("libtikv_jemallocator-*.rlib")
    subprocess.run(command.split() + ["-L", f"dependency={deps}", "--extern",
                   f"tikv_jemallocator={jem}", str(HERE.relative_to(ROOT)/"probe.rs"),
                   "--out-dir", tmp], cwd=ROOT, check=True)
    return (Path(tmp)/"app.o").read_bytes()


def iterator_record(data, obj, va, negative):
    _, frames = eh_frame_records(data)
    node = ELFFile(BytesIO(data))
    text = node.get_section_by_name(".text")
    base = text["sh_addr"]
    text = text.data()
    frame, = [f for f in frames if f["start"] == va]
    size = 249 if va == PAIR else 68
    check(frame["end"] == va+size and frame["lsda"] == (0x20da00 if va == PAIR else None),
          "iterator FDE")
    raw = text[va-base:va-base+size]
    elf = ELFFile(BytesIO(obj))
    tab = elf.get_section_by_name(".symtab")
    shapes = {VA: "$u5b$app..Item$u5d$", SINGLE: "alloc..vec..into_iter..IntoIter",
              PAIR: "$LP$core..option..Option"}
    symbols = {}
    for target, shape in shapes.items():
        sym, = [s for s in tab.iter_symbols() if s["st_info"]["type"] == "STT_FUNC"
                and "drop_in_place$LT$"+shape in s.name]
        sec = elf.get_section(sym["st_shndx"])
        check(sym["st_value"] == 0 and sym["st_size"] == len(sec.data())
              and sec.name == ".text."+sym.name, "symbol bounds")
        symbols[target] = sym
    sym = symbols[va]
    body = elf.get_section(sym["st_shndx"]).data()
    check(len(body) == size, "iterator length")
    got = {SLOT: (FREE, "_rjem_sdallocx"), PANIC: (0x1680cab, "panic_in_cleanup")}
    dyn = {a:v for a, k, v in struct.iter_unpack("<QQq", node.get_section_by_name(".rela.dyn").data())
           if k == 8}
    check(all(dyn[k] == v[0] for k,v in got.items()), "dynamic slot")
    pos, = node.address_offsets(RESUME)
    stub = data[pos:pos+6]
    slot = rel32(stub, RESUME, 2)
    imp, = [r for r in node.get_section_by_name(".rela.plt").iter_relocations()
            if r["r_offset"] == slot and r["r_info_type"] == 7]
    check(stub[:2] == b"\xff\x25" and node.get_section_by_name(".dynsym").get_symbol(
          imp["r_info_sym"]).name == "_Unwind_Resume", "resume import")
    targets = ([VA, SLOT, VA, SLOT, SLOT, RESUME, SLOT, SINGLE, RESUME, PANIC]
               if va == PAIR else [VA, SLOT])
    table, = [s for s in elf.iter_sections()
              if s["sh_type"] in ("SHT_RELA", "SHT_REL") and s["sh_info"] == sym["st_shndx"]]
    masks, edges = [], []
    for r, target in zip(table.iter_relocations(), targets, strict=True):
        off, kind = r["r_offset"], r["r_info_type"]
        ref = tab.get_symbol(r["r_info_sym"])
        name = ref.name or elf.get_section(ref["st_shndx"]).name
        check(body[off:off+4] == bytes(4) and r["r_addend"] == -4, "field")
        masks.append(dict(offset=off, width=4, kind=kind, addend=-4))
        check(kind == (9 if target in got else 4), "relocation kind")
        edge = dict(symbol=name, operand=va+off, destination=destination(raw,va,off,target),
                    target_field=raw[off:off+4].hex())
        if target in got:
            check(name.endswith(got[target][1]), "GOT symbol")
            edge["points_to"] = dyn[target]
        elif target == RESUME:
            check(name == "_Unwind_Resume", "PLT call")
            edge["jump_slot"] = slot
        else:
            check(ref["st_shndx"] == symbols[target]["st_shndx"] and ref["st_value"] == 0,
                  "child symbol")
            edge["same_build_length"] = symbols[target]["st_size"]
        edges.append(edge)
    stats = compare(body,raw,masks)
    check(stats["relocation_qualified"] != negative, "iterator comparison")
    record = dict(**frame, **stats, name=sym.name, object_hex=body.hex(), edges=edges,
                  target_body_sha256=sha(raw), source_body_sha256=sha(body), relocations=masks)
    if negative:
        check(stats["non_relocation_difference_offsets"] ==
              list(range(13,21))+[40,62,100,122,163,201], "656-byte control")
        return record, body
    record.update(unwind(elf, sym, frame, data))
    callers = incoming(text,base,va,frames)
    if va == PAIR:
        check([(x["caller"],x["site"],x["opcode"]) for x in callers] ==
              [(0x236c710,0x236c917,"call")], "iterator caller")
    matches = twins(text,base,body,masks,frames)
    check([m["start"] for m in matches if m["slots"] == targets] == [va], "iterator twins")
    if va == PAIR:
        check(frame["fde"] == 0x10f39f0 and len(matches) == 2 and
              matches[1] == dict(start=0x5b1aa80, slots=[
                  0x5948190,SLOT,0x5948190,SLOT,SLOT,RESUME,SLOT,0x59cf3f0,RESUME,PANIC
              ]), "different helper twin")
        check([e["same_build_length"] for e in edges if "same_build_length" in e] ==
              [190,190,121], "local helper lengths")
    record.update(callers=callers, masked_fde_matches=matches)
    for i in range(size):
        bad = bytearray(raw)
        bad[i] ^= 1
        fields = [m["offset"] for m in masks if m["offset"] <= i < m["offset"]+4]
        check(compare(body,bad,masks)["relocation_qualified"] == bool(fields), "code mutation")
        for off in fields:
            try:
                destination(bad,va,off,rel32(raw,va,off))
            except ValueError:
                continue
            raise ValueError("iterator redirect accepted")
    try:
        compare(body[:-1],raw,masks)
    except ValueError:
        return record, body
    raise ValueError("iterator truncation accepted")


def build_delta(records, bodies_sha, census_sha):
    base = HERE.relative_to(ROOT)
    code, evidence = [str(base / f) for f in ("bodies.bin", "census.json")]
    windows = []
    for i, r in enumerate(records):
        if r["start"] not in REGISTER:
            continue
        check(r["relocation_qualified"], "unqualified")
        check(r["source_offset"] >= 0, "negative source offset")
        windows.append(dict(id=WINDOW_PREFIX + format(r["start"], "x"),
                            label=("core drop_in_place of a slice of 648-byte paired entries (layout model)"
                                   if r["start"] == VA else
                                   "core drop_in_place of two optional Vec iterators over 648-byte entries"),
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
    parser.add_argument("--target-dir", type=Path, default=ROOT/"work/paired-entry-deps")
    args = parser.parse_args()
    data = (ROOT / "artifacts/node/115/hl-node").read_bytes()
    check(sha(data) == DIGEST, "node #115 digest")
    version = subprocess.check_output(["rustc", "+1.95.0", "-Vv"], text=True)
    check("59807616e1fa2540724bfbac14d7976d7e4a3860" in version, "compiler")
    deps = args.target_dir.resolve()
    subprocess.run(CARGO.split()+["--target-dir",deps],cwd=HARNESS,check=True)

    results, blob = [], b""
    for variant in ("", "wide", "cow"):
        with tempfile.TemporaryDirectory(dir=ROOT/"work") as one, tempfile.TemporaryDirectory(dir=ROOT/"work") as two:
            name, obj = build(one, deps/"release/deps", variant)
            check((name, obj) == build(two, deps/"release/deps", variant), "nondeterministic objects")
        record, body = analyze(data, name, obj, variant == "wide")
        if variant == "cow":
            check(body == blob[:END-VA], "layout ambiguity control")
        record["source_offset"] = len(blob)
        blob += body
        results.append(record)
        print(variant or "positive", hex(VA), record["raw_equal_bytes"], "/", len(body),
              "raw equal, non-field differences", record["non_relocation_difference_offsets"])
    print("incoming", [(hex(r["caller"]), hex(r["site"])) for r in results[0]["callers"]])
    probes = {}
    for tag, va, command in [("pair", PAIR, PAIR_BUILD), ("single", SINGLE, ITER_BUILD),
                             ("long", PAIR, PAIR_BUILD+" --cfg long")]:
        with tempfile.TemporaryDirectory(dir=ROOT/"work") as one, tempfile.TemporaryDirectory(dir=ROOT/"work") as two:
            obj = iter_build(one, deps/"release/deps", command)
            check(obj == iter_build(two, deps/"release/deps", command), "iterator nondeterminism")
        record, body = iterator_record(data,obj,va,tag=="long")
        record.update(source_offset=len(blob), command=command)
        probes[tag] = record
        blob += body
        print(tag, hex(va), record["raw_equal_bytes"], "/", len(body), "raw equal, non-field differences",
              record["non_relocation_difference_offsets"])
    files = [HERE/"probe.rs", HARNESS/"Cargo.lock", HARNESS/"Cargo.toml"]
    doc = dict(target_sha256=DIGEST, cargo=CARGO, compiler=version, builds=2,
               inputs={str(f.relative_to(ROOT)):sha(f.read_bytes()) for f in files},
               records=[results[0],probes["pair"]], single=probes["single"], long=probes["long"],
               wide=results[1], cow=results[2], command=BUILD,
               wide_flag="--cfg wide", cow_flag="--cfg cow")
    for name, payload in (("bodies.bin", blob), ("census.json", (json.dumps(doc, indent=2)+"\n").encode())):
        path = HERE / name
        if args.generate:
            path.write_bytes(payload)
        check(path.read_bytes() == payload, "stale " + name)
    print("RE-001 #115", DIGEST, "two identical builds per probe")
    print("Slice and iterator mutations, redirects, truncation, CFI, twin and width checks passed")
    if args.register:
        from register_census_delta import register
        register(HERE)
        root = ROOT/"research/byte-windows.json"
        reg = json.loads(root.read_bytes())
        rows = reg["windows"][-len(REGISTER):]
        check([w["id"] for w in rows] == [WINDOW_PREFIX + format(a, "x") for a in REGISTER],
              "unexpected registration")
        del reg["windows"][-len(REGISTER):]
        for row in rows:
            path = ROOT / "research/byte-windows" / ("dep-" + row["dependency"] + "-02.json")
            check(str(path.relative_to(ROOT)) in reg["shards"], "missing shard")
            shard = json.loads(path.read_bytes())
            shard["windows"].append(row)
            path.write_text(json.dumps(shard, separators=(",", ":")) + "\n")
        root.write_text(json.dumps(reg, separators=(",", ":")) + "\n")
