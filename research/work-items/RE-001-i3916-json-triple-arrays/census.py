"""RE-001 #3916. Three-element arrays in indented JSON (serde_core [T; 3] writer)."""
import argparse
from hashlib import sha256
import json
import os
from pathlib import Path
import runpy
import struct
import subprocess
import tempfile
import shutil

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
BASE = HERE.parent / "RE-010-alt-action-serializers"
LIB = runpy.run_path(str(BASE/"rebuild.py"))
COMMON = runpy.run_path(str(HERE.parent/"RE-001-node115-map-choice-drops/census.py"))
PAIRS_DIR = HERE.parent/"RE-001-node115-json-side-arrays"
from vaults_registry_i3925 import load, upsert_windows

DIGEST = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
HARNESS = HERE.parent/"RE-006-i3921-l4-snapshot-serialize/harness"
CARGO = "cargo +1.95.0 build -j3 --release --offline --locked"
END = 0x2331920
TRIPLES = {
    0x22e3e00: (24, 0x2569470, 0x29a0a50, 0x29a0afa, "collect_seq"),
    0x22e4160: (32, 0x2d17ac0, 0x2597d70, 0x2597f1f, "..KindMap$"),
}
LOCATION = (0x642dc00, (1979, 9))
STRIDE_AT = (0x112, 0x1d4)
GOT = {0x64df520: 0x1681da0}
BIN, DOC = HERE/"bodies.bin", HERE/"census.json"


def sha(b):
    return sha256(b).hexdigest()


def check(ok, reason):
    if not ok:
        raise ValueError(reason)
def cfi(path, name, image, frame):
    length = frame["end"] - frame["start"]
    with path.open("rb") as f:
        elf = ELFFile(f)
        symbols = elf.get_section_by_name(".symtab")
        sym, = symbols.get_symbol_by_name(name)
        check(sym["st_info"]["type"] == "STT_FUNC" and sym["st_size"] == length
              and sym["st_value"] == 0 and elf.get_section(sym["st_shndx"])["sh_size"] == length,
              "whole compiler section")
        off, = [r["r_offset"] for r in elf.get_section_by_name(".rela.eh_frame").iter_relocations()
                if r["r_info_type"] == 2 and r["r_addend"] == 0
                and symbols.get_symbol(r["r_info_sym"])["st_shndx"] == sym["st_shndx"]]
        src = COMMON["frame_at"](elf.get_section_by_name(".eh_frame").data(), off-8)
        dst = COMMON["frame_at"](image.data, frame["fde"])
        check(frame["lsda"] is None and src[12:17] == dst[12:17] == struct.pack("<IB", length, 0)
              and src[17:].rstrip(bytes(1)) == dst[17:].rstrip(bytes(1)), "CFI")
        return [src.hex(), dst.hex()]


def check_body(a, source, raw, fields, addresses):
    result = LIB["compare"](source, raw, fields)
    check(result["relocation_qualified"], "instructions")
    for f, dest in zip(fields, addresses, strict=True):
        COMMON["destination"](raw, a, f["offset"], dest)
    return result


def location(path, name, offset, coord):
    with path.open("rb") as f:
        elf = ELFFile(f)
        syms = elf.get_section_by_name(".symtab")
        root, = syms.get_symbol_by_name(name)
        def refer(sec, offset, typ):
            rela = elf.get_section_by_name(".rela"+sec.name)
            entry, = [r for r in rela.iter_relocations() if r["r_offset"] == offset]
            check(entry["r_info_type"] == typ, "Location relocation")
            sym = syms.get_symbol(entry["r_info_sym"])
            start = sym["st_value"] + entry["r_addend"] + (4 if typ == 2 else 0)
            return elf.get_section(sym["st_shndx"]), start
        loc, pos = refer(elf.get_section(root["st_shndx"]), offset, 2)
        zero, size, line, col = struct.unpack_from("<QQII", loc.data(), pos)
        label, at = refer(loc, pos, 1)
        src = label.data()[at:at+size]
        check(zero == 0 and (line, col) == coord and src.endswith(b"/serde_json-1.0.154/src/ser.rs"),
              "source panic location")
        return [src.split(b"/")[-3].decode(), line, col]





def build(cache):
    with tempfile.TemporaryDirectory(dir=ROOT/"work") as tmp:
        crate = Path(tmp)/"harness"
        shutil.copytree(HARNESS, crate, ignore=shutil.ignore_patterns("target"))
        with (crate/"types/src/lib.rs").open("a") as f:
            f.write("\n" + (PAIRS_DIR/"elements.rs").read_text())
            f.write("\n" + (HERE/"elements.rs").read_text())
        user = crate/"json_user/src/lib.rs"
        text = user.read_text()
        anchor = "    pin::<Row<l4_types::order::Order>>();"
        check(text.count(anchor) == 1, "pin site")
        pins = (PAIRS_DIR/"pins.rs").read_text() + (HERE/"pins.rs").read_text()
        user.write_text(text.replace(anchor, pins+anchor))
        for source in crate.rglob("*.rs"):
            source.touch()
        result = subprocess.run(CARGO.split()+["--target-dir",cache], cwd=crate, check=True,
                                env=dict(os.environ, RUSTFLAGS="-Csave-temps"),
                                stderr=subprocess.PIPE, text=True)
        check("Compiling l4_json_user " in result.stderr and "Compiling l4_app " in result.stderr,
              "fresh codegen")
        return sorted((cache/"release/deps").glob("l4_app-*l4_json_user-*.rcgu.o"))


def object_set(paths):
    defs = {}
    for path in paths:
        for name, body, refs in LIB["read_object"](path)[0]:
            check(name not in defs, "ambiguous object symbol")
            defs[name] = (path, body, refs)
    roots = {}
    for name, (path, body, refs) in defs.items():
        if "SerializeSeq$GT$3end" in name:
            check(0 not in roots, "duplicate SerializeSeq end root")
            roots[0] = name
        elif "u5b$T$u3b$$u20$3$u5d" in name and "9serialize" in name:
            for stride, _, _, _, label in TRIPLES.values():
                if any(label in (sym or "") for _, (_, sym) in refs):
                    check(stride not in roots, "duplicate triple")
                    roots[stride] = name
    check(set(roots) == {0, 24, 32}, "selected functions")
    return defs, roots


def compare_one(image, frame, defs, roots):
    a = frame["start"]
    stride, child, _, _, label = TRIPLES[a] if a != END else (0, None, 0, 0, None)
    name = roots[stride]
    path, source, refs = defs[name]
    raw = image.body(a)
    check(len(source) == len(raw) == (855 if stride else 346), "extent")
    check(len(refs) == (16 if stride else 9), "field count")
    fields, addresses, roles, locations, helpers = [], [], [], [], {}
    for field, (kind, sym) in refs:
        off = field["offset"]
        check(field["addend"] == -4 and field["width"] == 4 and source[off:off+4] == bytes(4), "RELA")
        if kind == "data":
            if stride:
                check(off == 845, "location field")
                role, dest, typ = "location", LOCATION[0], 2
                locations.append(location(path, name, off, LOCATION[1]))
            else:
                role, dest, typ = "location", {249:0x642deb8,336:0x642dc30}[off], 2
        elif kind == "bytes":
            role, dest, typ = "message", 0x5ea9e8, 2
            check(bytes.fromhex(sym) == b"internal error: entered unreachable code"
                  == image.data[dest:dest+40], "panic string")
        elif sym == "memcpy":
            role, dest, typ = "memcpy", 0x64df508, 9
        elif "panic_const_add_overflow" in sym:
            role, dest, typ = "increment", 0x64df520, 9
        elif "panic_const_sub_overflow" in sym:
            role, dest, typ = "decrement", 0x64df848, 9
        elif sym.endswith("panicking5panic"):
            role, dest, typ = "panic", 0x64df730, 9
        elif "do_reserve_and_handle" in sym:
            role, dest, typ = "reserve", 0x231e050, 4
        elif sym == roots[0]:
            role, dest, typ = "end", END, 4
        else:
            check(stride and label in sym, "element")
            role, dest, typ = "element", child, 4
        check(field["kind"] == typ, "relocation type")
        fields.append(field)
        addresses.append(dest)
        roles.append(role)
        if typ == 4:
            _, code, children = defs[sym]
            native = image.body(dest)
            helper = dict(symbol=sym, size=len(code), target_size=len(native),
                          source_sha256=sha(code), target_sha256=sha(native))
            if len(code) == len(native):
                helper["comparison"] = LIB["compare"](code, native, [r for r,_ in children])
            check(helper == helpers.setdefault(role, helper), "helper binding")
    if stride:
        check(roles.count("element") == 3 and helpers["end"]["comparison"]["relocation_qualified"],
              "triple calls")
        check(source[STRIDE_AT[0]] == stride and source[STRIDE_AT[1]] == 2*stride, "stride")
    metrics = check_body(a, source, raw, fields, addresses)
    for bad in (raw[:-1], bytes([raw[0]^1])+raw[1:]):
        try:
            check_body(a, source, bad, fields, addresses)
        except ValueError:
            continue
        raise ValueError("accepted extent or opcode corruption")
    if stride:
        try:
            check_body(a, defs[roots[56-stride]][1], raw, fields, addresses)
        except ValueError:
            pass
        else:
            raise ValueError("accepted the other element layout")
    for field, dest in zip(fields, addresses, strict=True):
        off = field["offset"]
        bad = bytearray(raw)
        bad[off] ^= 1
        try:
            COMMON["destination"](bad, a, off, dest)
        except ValueError:
            continue
        raise ValueError("accepted redirect")
    return dict(**frame, symbol=name, relocations=fields, destinations=addresses, roles=roles,
                helpers=helpers, panic=locations, frames=cfi(path, name, image, frame),
                stride=stride, source_body_sha256=sha(source), target_body_sha256=sha(raw), **metrics)


def analyze(image, selected, cache):
    defs, roots = object_set(build(cache))
    offsets, blob = {0: None}, b""
    for stride in (24, 32):
        offsets[stride] = len(blob)
        blob += defs[roots[stride]][1]
    rows = []
    for f in selected:
        r = compare_one(image, f, defs, roots)
        r["source_offset"] = offsets[r["stride"]]
        rows.append(r)
    return rows, blob


def references(image, frames, rows):
    with LIB["NODE"].open("rb") as f:
        elf = ELFFile(f)
        text = elf.get_section_by_name(".text")
        code, va = text.data(), text["sh_addr"]
        for r in rows:
            a = r["start"]
            incoming = COMMON["incoming"](code, va, a, frames)
            if a == END:
                check(len(incoming) == 17 and set(TRIPLES) <= {i["caller"] for i in incoming}, "end users")
            else:
                _, _, caller, site, _ = TRIPLES[a]
                check([(i["caller"],i["site"],i["opcode"]) for i in incoming] ==
                      [(caller, site, "call")], "triple user")
                twins = COMMON["twins"](code, va, image.body(a), r["relocations"], frames)
                check([t["start"] for t in twins] == [a], "twin census")
                r["peers"] = twins
            r["callers"] = incoming
        rela = elf.get_section_by_name(".rela.dyn")
        slot, = [r for r in rela.iter_relocations() if r["r_offset"] == 0x64df508]
        check(slot["r_info_type"] == 6 and elf.get_section_by_name(".dynsym").get_symbol(
            slot["r_info_sym"]).name == "memcpy", "memcpy slot")
        dyn = {s:v for s,t,v in struct.iter_unpack("<QQq", rela.data()) if t == 8}
        check(GOT.items() <= dyn.items(), "panic slots")
        loc, coord = LOCATION
        at, = elf.address_offsets(loc)
        zero, length, line, col = struct.unpack_from("<QQII", image.data, at)
        label, = elf.address_offsets(dyn[loc])
        check(zero == 0 and (line,col) == coord and dyn[loc] == 0x449ad3 and
              image.data[label:label+length].endswith(b"z_vendor/serde_json/src/ser.rs"), "target data")
        return dict(panic_file=0x449ad3, panic_slots=GOT, location=LOCATION, memcpy=0x64df508)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--target-dir", type=Path, default=ROOT/"work/json-triple-array-build")
    parser.add_argument("--record", action="store_true")
    parser.add_argument("--register", action="store_true")
    args = parser.parse_args()
    image = LIB["Image"](LIB["NODE"].read_bytes())
    check(sha(image.data) == DIGEST, "target")
    _, frames = LIB["eh_frame_records"](image.data)
    targets = [*TRIPLES, END]
    selected = sorted((f for f in frames if f["start"] in targets), key=lambda f: targets.index(f["start"]))
    check([f["start"] for f in selected] == targets, "FDE bounds")
    (ROOT/"work").mkdir(exist_ok=True)
    cache = args.target_dir.resolve()
    rows, blob = analyze(image, selected, cache)
    check((rows, blob) == analyze(image, selected, cache), "rebuild")
    data = references(image, frames, rows)
    files = [BASE/"rebuild.py", HERE/"elements.rs", HERE/"pins.rs", PAIRS_DIR/"elements.rs",
             PAIRS_DIR/"pins.rs", HERE.parent/"RE-001-node115-map-choice-drops/census.py"]
    files += sorted(p for p in HARNESS.rglob("*") if p.is_file() and "target" not in p.parts)
    doc = dict(target_sha256=DIGEST, records=rows, data=data, cargo=CARGO,
               compiler=subprocess.check_output(["rustc","+1.95.0","-Vv"],text=True),
               inputs={str(p.relative_to(ROOT)):sha(p.read_bytes()) for p in files})
    record = (json.dumps(doc, separators=(",", ":"))+"\n").encode()
    if args.record:
        BIN.write_bytes(blob)
        DOC.write_bytes(record)
    check(blob == BIN.read_bytes() and record == DOC.read_bytes(), "stale replay")
    print("RE-001 #3916 #115", DIGEST, "two identical comparisons")
    windows = []
    for i,r in enumerate(rows):
        a = r["start"]
        length = r["end"]-a
        print(hex(a), r["raw_equal_bytes"], "/", length, "raw,", r["equal_non_relocation_bytes"],
              "outside", len(r["relocations"]), "fields, direct users", len(r["callers"]))
        if a == END:
            print("Existing finalizer comparison only, no registration")
            continue
        stride, child, caller = TRIPLES[a][:3]
        label = (f"serde_core 1.0.229 [T; 3] pretty JSON, {stride}-byte layout carrier, "
                 f"element writer {child:#x} unreproduced here, caller {caller:#x}")
        windows.append(dict(id=f"node115-json-triple-arrays-{a:x}", component="foundation",
            dependency="vendored-crates", target="node115", start=a, end=r["end"], label=label,
            source_kind="Rust 1.95.0 ThinLTO serde array and Compound specializations",
            boundary_basis="Complete STT_FUNC and FDE, matching CFI, direct callers and ser.rs location",
            target_body_sha256=r["target_body_sha256"], evidence=str(DOC.relative_to(ROOT)),
            source=dict(path=str(BIN.relative_to(ROOT)), encoding="binary", offset=r["source_offset"],
                        length=length, body_sha256=r["source_body_sha256"]),
            relocations=dict(path=str(DOC.relative_to(ROOT)), pointer=["records",i,"relocations"])))
    print("Rejected truncations, flipped opcodes, the other element layout and redirected operands")
    if args.register or not args.record:
        registry = load()
        pins = {str(p.relative_to(ROOT)):sha(p.read_bytes()) for p in (BIN,DOC)}
        for w in windows:
            hits = [r for r in registry["windows"] if r["target"]=="node115"
                    and r["start"] < w["end"] and w["start"] < r["end"]]
            check(hits == [w] or (args.register and not hits), "overlap")
        if args.register:
            upsert_windows(windows, shard="research/byte-windows/dep-vendored-crates-p12.json", evidence=pins)
        else:
            check(pins.items() <= registry["evidence_sha256"].items(), "pins")


if __name__ == "__main__":
    main()
