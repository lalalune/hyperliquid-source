"""RE-001 #3929. Static A borrowed string in an indented JSON variant."""
import argparse
import csv
from hashlib import sha256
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
BASE = HERE.parent / "RE-010-alt-action-serializers"
LIB = runpy.run_path(str(BASE/"rebuild.py"))
COMMON = runpy.run_path(str(HERE.parent/"RE-001-node115-map-choice-drops/census.py"))
from vaults_registry_i3925 import load, upsert_windows

DIGEST = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
A = 0x2837720
HARNESS = HERE.parent/"RE-002-i3929-p12-vote-action-pretty-json/harness/src"
CARGO = ("cargo +1.95.0 build -j3 --release --offline --locked --target x86_64-unknown-linux-gnu "
         "-p node115-alt-trading-action-serialize -p serde_json -p serde -p tikv-jemallocator")
BIN, DOC = HERE/"bodies.bin", HERE/"census.json"


def sha(b):
    return sha256(b).hexdigest()


def check(ok, reason):
    if not ok:
        raise ValueError(reason)


def cfi(path, name, image, frame):
    with path.open("rb") as f:
        elf = ELFFile(f)
        symbols = elf.get_section_by_name(".symtab")
        sym, = symbols.get_symbol_by_name(name)
        check(sym["st_info"]["type"] == "STT_FUNC" and sym["st_size"] == 1029
              and sym["st_value"] == 0 and elf.get_section(sym["st_shndx"])["sh_size"] == 1029,
              "whole compiler section")
        off, = [r["r_offset"] for r in elf.get_section_by_name(".rela.eh_frame").iter_relocations()
                if r["r_info_type"] == 2 and r["r_addend"] == 0
                and symbols.get_symbol(r["r_info_sym"])["st_shndx"] == sym["st_shndx"]]
        src = COMMON["frame_at"](elf.get_section_by_name(".eh_frame").data(), off-8)
        dst = COMMON["frame_at"](image.data, frame["fde"])
        check(frame["lsda"] is None and src[12:17] == dst[12:17] == struct.pack("<IB", 1029, 0)
              and src[17:].rstrip(bytes(1)) == dst[17:].rstrip(bytes(1)), "CFI")
        return [src.hex(), dst.hex()]


def check_body(a, source, raw, fields, addresses):
    result = LIB["compare"](source, raw, fields)
    check(result["relocation_qualified"], "instructions")
    for f, dest in zip(fields, addresses, strict=True):
        COMMON["destination"](raw, a, f["offset"], dest)
    return result


def location(path, name):
    with path.open("rb") as f:
        elf = ELFFile(f)
        syms = elf.get_section_by_name(".symtab")
        root, = syms.get_symbol_by_name(name)
        def refer(sec, offset):
            section = elf.get_section(sec["st_shndx"])
            rela = elf.get_section_by_name(".rela"+section.name)
            entry, = [r for r in rela.iter_relocations() if r["r_offset"] == offset]
            return syms.get_symbol(entry["r_info_sym"])
        loc = refer(root, 1019)
        raw = elf.get_section(loc["st_shndx"]).data()
        zero, size, line, col = struct.unpack("<QQII", raw)
        src = elf.get_section(refer(loc, 0)["st_shndx"]).data()[:size]
        check(zero == 0 and (line, col) == (2022, 9) and src.endswith(b"/serde_json-1.0.154/src/ser.rs"),
              "source panic location")
        return [src.split(b"/")[-3].decode(), line, col]


def analyze(image, deps, frame, direct=False):
    with tempfile.TemporaryDirectory(dir=ROOT/"work") as d:
        subprocess.run(["bash", HERE/"build.sh", d, deps, "direct" if direct else "borrow"], check=True)
        defs, roots = {}, []
        for path in sorted(Path(d).glob("test.*.rcgu.o")):
            if not path.read_bytes().startswith(b"\x7fELF"):
                continue
            for name, code, refs in LIB["read_object"](path)[0]:
                if "11vote_action5field" in name:
                    roots.append((path, name, code, refs))
                defs.setdefault(name, []).append((path, code, refs))
        (path, name, source, refs), = roots
        if direct:
            check(len(source) == 1001, "by-value control")
            return dict(size=len(source), source_sha256=sha(source))
        check(len(source) == 1029 and len(refs) == 17, "source")
        addresses, fields, roles = [], [], []
        helpers = {}
        for f, (kind, sym) in refs:
            off = f["offset"]
            check(f["addend"] == -4 and f["width"] == 4 and source[off:off+4] == bytes(4), "RELA")
            if sym == "memcpy":
                role, dest, typ = "memcpy", 0x64df508, 9
            elif kind == "data":
                role, dest, typ = "ser.rs", 0x6440c20, 2
            elif "panic_const_add_overflow" in sym:
                role, dest, typ = "overflow", 0x64df520, 9
            elif "do_reserve_and_handle" in sym:
                role, dest, typ = "reserve", 0x231e050, 4
            else:
                check("format_escaped_str_contents" in sym, "unknown helper")
                role, dest, typ = "escape", 0x25bf330, 4
            check(f["kind"] == typ, "relocation type")
            fields.append(f)
            addresses.append(dest)
            roles.append(role)
            if typ == 4 and role not in helpers:
                local = [x for x in defs[sym] if x[0] == path]
                (_, code, children), = local or defs[sym]
                native = image.body(dest)
                helper = dict(symbol=sym, size=len(code), target_size=len(native),
                              source_sha256=sha(code), target_sha256=sha(native))
                if len(code) == len(native):
                    helper["comparison"] = LIB["compare"](code, native, [r for r,_ in children])
                helpers[role] = helper
        check([roles.count(s) for s in ("memcpy","ser.rs","overflow","reserve","escape")] == [2,1,1,11,2],
              "role counts")
        check(helpers["escape"]["comparison"]["relocation_qualified"]
              and helpers["reserve"]["size"] != helpers["reserve"]["target_size"], "helper control")
        raw = image.body(A)
        metrics = check_body(A, source, raw, fields, addresses)
        for bad in (raw[:-1], bytes([raw[0]^1])+raw[1:]):
            try:
                check_body(A, source, bad, fields, addresses)
            except ValueError:
                continue
            raise ValueError("accepted extent or opcode corruption")
        for field, dest in zip(fields, addresses, strict=True):
            off = field["offset"]
            bad = bytearray(raw)
            bad[off] ^= 1
            try:
                COMMON["destination"](bad, A, off, dest)
            except ValueError:
                continue
            raise ValueError("accepted redirect")
        row = dict(**frame, symbol=name, relocations=fields, destinations=addresses, roles=roles,
                   helpers=helpers, panic=location(path, name), frames=cfi(path, name, image, frame),
                   source_offset=0, source_body_sha256=sha(source), target_body_sha256=sha(raw), **metrics)
        return row, source


def references(image, frames, fields, source):
    with LIB["NODE"].open("rb") as f:
        elf = ELFFile(f)
        text = elf.get_section_by_name(".text")
        code, va = text.data(), text["sh_addr"]
        incoming = COMMON["incoming"](code, va, A, frames)
        check([(i["caller"],i["site"],i["opcode"]) for i in incoming] ==
              [(0x28e4b90,0x28e4f47,"jmp"), (0x28f20d0,0x28f2d77,"jmp"),
               (0x2915860,0x291589a,"jmp")], "incoming")
        twins = COMMON["twins"](code, va, source, fields, frames)
        check([t["start"] for t in twins] == [A], "twin census")
        rela = elf.get_section_by_name(".rela.dyn")
        slot, = [r for r in rela.iter_relocations() if r["r_offset"] == 0x64df508]
        check(slot["r_info_type"] == 6 and elf.get_section_by_name(".dynsym").get_symbol(
            slot["r_info_sym"]).name == "memcpy", "memcpy slot")
        dyn = {s:v for s,t,v in struct.iter_unpack("<QQq", rela.data()) if t == 8}
        at, = elf.address_offsets(0x6440c20)
        zero, length, line, col = struct.unpack_from("<QQII", image.data, at)
        label, = elf.address_offsets(dyn[0x6440c20])
        check(dyn[0x64df520] == 0x1681da0 and (zero,line,col) == (0,2022,9)
              and image.data[label:label+length].endswith(b"z_vendor/serde_json/src/ser.rs"), "target data")
        return dict(callers=incoming, peers=twins, panic_file=dyn[0x6440c20], overflow=dyn[0x64df520])


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--target-dir", type=Path, default=ROOT/"work/vote-label-deps")
    parser.add_argument("--record", action="store_true")
    parser.add_argument("--register", action="store_true")
    args = parser.parse_args()
    image = LIB["Image"](LIB["NODE"].read_bytes())
    check(sha(image.data) == DIGEST, "target")
    _, frames = LIB["eh_frame_records"](image.data)
    with (HERE.parent/"RE-001-node115-fde-residual-ledger-s3/residual.tsv").open() as f:
        ledger = {int(r["start_va"],16):int(r["end_va"],16) for r in csv.DictReader(f,delimiter="\t")
                  if not r["same_neighbour_attribution_inference"]}
    deps = args.target_dir.resolve()
    manifest = BASE/"harness/Cargo.toml"
    subprocess.run(CARGO.split()+["--manifest-path", manifest, "--target-dir", deps],
                   env=dict(os.environ, RUSTFLAGS="-C save-temps", CARGO_PROFILE_RELEASE_CODEGEN_UNITS="16"),
                   check=True)
    frame, = [r for r in frames if r["start"] == A]
    check(frame["end"] == ledger[A] == A+1029, "S3 and FDE")
    row, blob = analyze(image, deps, frame)
    check((row, blob) == analyze(image, deps, frame), "rebuild")
    row["direct_control"] = analyze(image, deps, frame, True)
    row.update(references(image, frames, row["relocations"], blob))
    rows = [row]
    files = [manifest, manifest.with_suffix(".lock"), BASE/"rebuild.py",
             HARNESS/"vote_action.rs", HARNESS/"main.rs",
             HERE/"vote_action.patch", HERE/"main.patch", HERE/"build.sh"]
    doc = dict(target_sha256=DIGEST, records=rows, cargo=CARGO,
               compiler=subprocess.check_output(["rustc","+1.95.0","-Vv"],text=True),
               inputs={str(p.relative_to(ROOT)):sha(p.read_bytes()) for p in files})
    record = (json.dumps(doc, separators=(",", ":"))+"\n").encode()
    if args.record:
        BIN.write_bytes(blob)
        DOC.write_bytes(record)
    check(blob == BIN.read_bytes() and record == DOC.read_bytes(), "stale replay")
    print("RE-001 #115", DIGEST, "two identical comparisons", flush=True)
    windows = []
    for i,r in enumerate(rows):
        a = r["start"]
        print(hex(a), r["raw_equal_bytes"], "/ 1029 raw,", r["equal_non_relocation_bytes"],
              "outside 17 fields, 3 callers, 1 equal FDE, direct control 1001", flush=True)
        windows.append(dict(id=f"node115-borrowed-json-label-{a:x}", component="action-wire", dependency="vendored-crates", target="node115",
            start=a, end=r["end"], label="serde_json PrettyFormatter newtype variant with borrowed string",
            source_kind="Rust 1.95.0 ThinLTO generic delegation",
            boundary_basis="Complete symbol and FDE with CFI, three tail jumps and 17 operands",
            target_body_sha256=r["target_body_sha256"], evidence=str(DOC.relative_to(ROOT)),
            source=dict(path=str(BIN.relative_to(ROOT)), encoding="binary", offset=r["source_offset"],
                        length=1029, body_sha256=r["source_body_sha256"]),
            relocations=dict(path=str(DOC.relative_to(ROOT)), pointer=["records",i,"relocations"])))
    print("Rejected truncations, flipped opcodes and 17 redirected operands", flush=True)
    if not args.record:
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
