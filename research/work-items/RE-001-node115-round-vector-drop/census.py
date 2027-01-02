"""RE-001 #3929 static cleanup of a header, vector of map pairs and trailing map."""
import argparse
import csv
from hashlib import sha256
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
BASE = HERE.parent / "RE-010-alt-action-serializers"
LIB = runpy.run_path(str(BASE/"rebuild.py"))
COMMON = runpy.run_path(str(HERE.parent/"RE-001-node115-map-choice-drops/census.py"))
from vaults_registry_i3925 import load, upsert_windows

DIGEST = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
HARNESS = HERE.parent/"RE-001-node115-upper-struct-drop-glue/harness"
CARGO = "cargo +1.95.0 build -j3 --locked --offline --release -p tikv-jemallocator"
RUST = ("rustc +1.95.0 --edition=2024 -O -Coverflow-checks=yes -Csymbol-mangling-version=v0 "
        "-Clinker=true -Clto=thin -Cllvm-args=-inline-cold-callsite-threshold=90 -Csave-temps -Ccodegen-units=")
FREE, RESUME, PANIC = 0x64df4a0, 0x63f0a50, 0x64df4c0
ROOT_VA, HEADER, PAIR, TREE, VECTOR, TAIL = 0x1d93930, 0x1da8da0, 0x22fc4b0, 0x2447f90, 0x1d9ca90, 0x1d95b80
EDGES = {
    ROOT_VA: [HEADER, PAIR, FREE, FREE, TREE, VECTOR, PAIR, FREE, TAIL, RESUME, PANIC, PANIC],
    TAIL: [FREE, TREE],
    VECTOR: [PAIR, FREE, PAIR, FREE, RESUME, PANIC],
}
NAMES = {HEADER:"7carrier6Header", PAIR:"7carrier4Pair", FREE:"_rjem_sdallocx", TREE:"10dying_next",
         VECTOR:"3vec3Vec", TAIL:"5L1MapyAhjc_", RESUME:"_Unwind_Resume", PANIC:"16panic_in_cleanup"}
CALLERS = {
    0x1d7f620: [0x1d865f2, 0x1d901df, 0x1d90e05, 0x1d92117],
    0x1d990c0: [0x1d99989, 0x1d99dfd],
    0x1da1a60: [0x1da1a95],
    0x1f2bd40: [0x1f2ef24, 0x1f2f04d],
    0x1f8c2f0: [0x1f8d216],
}
BIN, DOC = HERE/"bodies.bin", HERE/"census.json"


def sha(b):
    check(isinstance(b, (bytes, bytearray, memoryview)), 'digest input must be bytes')
    return sha256(b).hexdigest()


def check(ok, reason):
    if not ok:
        raise ValueError(reason)


def unwind(path, name, frame, image):
    size = frame["end"]-frame["start"]
    with path.open("rb") as f:
        elf = ELFFile(f)
        tab = elf.get_section_by_name(".symtab")
        sym, = tab.get_symbol_by_name(name)
        section = elf.get_section(sym["st_shndx"])
        check(sym["st_info"]["type"] == "STT_FUNC" and sym["st_value"] == 0
              and sym["st_size"] == section["sh_size"] == size, "whole source function")
        refs = {r["r_offset"]:tab.get_symbol(r["r_info_sym"])["st_shndx"]
                for r in elf.get_section_by_name(".rela.eh_frame").iter_relocations()
                if r["r_info_type"] == 2 and r["r_addend"] == 0}
        off, = [pos for pos, idx in refs.items() if idx == sym["st_shndx"]]
        lsda = elf.get_section(refs[off+9])
        check(lsda.name == ".gcc_except_table."+name and len(lsda.data()) == 52, "LSDA reference")
        at = frame["lsda"]
        check(image.data[at:at+52] == lsda.data(), "LSDA")
        src = COMMON["frame_at"](elf.get_section_by_name(".eh_frame").data(), off-8)
        dst = COMMON["frame_at"](image.data, frame["fde"])
        check(src[12:17] == dst[12:17] == struct.pack("<IB", size, 4)
              and src[21:].rstrip(bytes(1)) == dst[21:].rstrip(bytes(1)), "CFI")
        return dict(source=src.hex(), target=dst.hex(), lsda=lsda.data().hex())


def build(image, frame, deps, wrong=False):
    jem, = deps.glob("libtikv_jemallocator-*.rlib")
    with tempfile.TemporaryDirectory(dir=ROOT/"work") as tmp:
        flags = ["--cfg", "wrong"] if wrong else []
        subprocess.run((RUST+"4").split()+flags+["-L", f"dependency={deps}", "--extern",
                       f"tikv_jemallocator={jem}", "carrier.rs", "--out-dir", tmp], cwd=HERE, check=True)
        funcs = [(obj, name, body, refs) for obj in Path(tmp).glob("carrier.carrier.*.rcgu.o")
                 for name, body, refs in LIB["read_object"](obj)[0]]
        def resolve(parent, symbol):
            hits = [x for x in funcs if x[1] == symbol]
            result, = [x for x in hits if x[0] == parent] or hits
            return result

        root, = [x for x in funcs if "7carrier6Bundle" in x[1] and "13drop_in_place" in x[1]]
        if wrong:
            _, _, code, refs = root
            raw = image.body(ROOT_VA)
            check(len(code) == len(raw) and len(refs) == 12, "control bounds")
            comp = LIB["compare"](code, raw, [r for r,_ in refs])
            check(not comp["relocation_qualified"], "accepted shifted field")
            return dict(source=code.hex(), **comp)
        rows, blob, children = [], b"", {ROOT_VA:root}
        for addr in [ROOT_VA, VECTOR, TAIL]:
            obj, name, src, refs = children[addr]
            raw = image.body(addr)
            fields = [r for r,_ in refs]
            comp = LIB["compare"](src, raw, fields)
            check(len(src) == len(raw) and comp["relocation_qualified"], "extent or code")
            bindings = []
            for (field, (kind, sym)), target in zip(refs, EDGES[addr], strict=True):
                pos = field["offset"]
                check(kind == "symbol" and NAMES[target] in sym and field["width"] == 4
                      and field["kind"] == (9 if target in (FREE,PANIC) else 4)
                      and field["addend"] == -4 and src[pos:pos+4] == bytes(4), "object operand")
                COMMON["destination"](raw, addr, pos, target)
                if target not in (FREE,PANIC,RESUME):
                    child = resolve(obj, sym)
                    check(children.setdefault(target,child)[2] == child[2], "nested body")
                bindings.append(dict(target=target,symbol=sym))
                bad = bytearray(raw)
                bad[pos] ^= 1
                try:
                    COMMON["destination"](bad, addr, pos, target)
                except ValueError:
                    pass
                else:
                    raise ValueError("accepted redirect")
            for bad in (raw[:-1], bytes([raw[0]^1])+raw[1:]):
                try:
                    result = LIB["compare"](src,bad,fields)
                except ValueError:
                    continue
                check(not result["relocation_qualified"], "accepted opcode or extent change")
            row = dict(start=addr, end=addr+len(raw), symbol=name, source_body_sha256=sha(src),
                       target_body_sha256=sha(raw), source_offset=len(blob), relocations=fields,
                       bindings=bindings, **comp)
            if addr == ROOT_VA:
                row.update(frame=frame, unwind=unwind(obj,name,frame,image))
            rows.append(row)
            blob += src
        gaps = []
        for addr in (HEADER,PAIR,TREE):
            _, sym, code, refs = children[addr]
            raw = image.body(addr)
            fields = [r for r,_ in refs]
            comp = LIB["compare"](code,raw,fields) if len(code) == len(raw) else {}
            check(not comp.get("relocation_qualified"), "review new helper match")
            gaps.append(dict(start=addr, symbol=sym, source_size=len(code), target_size=len(raw),
                             source_sha256=sha(code), target_sha256=sha(raw), **comp))
        return rows,blob,gaps


def references(image, frames, rows, blob, registry):
    node = ELFFile(BytesIO(image.data))
    section = node.get_section_by_name(".text")
    text, base = section.data(), section["sh_addr"]
    refs = COMMON["incoming"](text, base, ROOT_VA, frames)
    check([(x["caller"],x["site"],x["opcode"]) for x in refs] ==
          [(caller,site,"jmp" if caller==0x1da1a60 else "call")
           for caller,sites in CALLERS.items() for site in sites], "caller xrefs")
    peers = COMMON["twins"](text, base, blob[:383], rows[0]["relocations"], frames)
    check([x["start"] for x in peers] == [0x187a800,0x1880160,ROOT_VA,0x1d98f40], "twins")
    dyn = {s:v for s,t,v in struct.iter_unpack("<QQq",node.get_section_by_name(".rela.dyn").data()) if t == 8}
    check(dyn[FREE] == 0x635de30, "sdallocx")
    at, = node.address_offsets(RESUME)
    stub = image.data[at:at+6]
    slot = COMMON["rel32"](stub,RESUME,2)
    plt, = [r for r in node.get_section_by_name(".rela.plt").iter_relocations()
            if r["r_offset"] == slot and r["r_info_type"] == 7]
    check(stub[:2] == b"\xff\x25" and node.get_section_by_name(".dynsym").get_symbol(
          plt["r_info_sym"]).name == "_Unwind_Resume", "unwind import")
    check(dyn[PANIC] == 0x1680cab, "panic_in_cleanup")
    helpers = {}
    for a in [HEADER, PAIR, TREE, TAIL, VECTOR, dyn[FREE], dyn[PANIC]]:
        w, = [w for w in registry["windows"] if w["target"]=="node115" and w["start"]==a]
        raw = image.body(a)
        check(sha(raw) == w["target_body_sha256"] and w["end"]==a+len(raw), "registered helper")
        helpers[hex(a)] = dict(window=w["id"],digest=sha(raw))
    return dict(sdallocx=dyn[FREE], panic=dyn[PANIC], unwind_stub=stub.hex(), unwind_slot=slot,
                helpers=helpers, callers=refs, peers=peers)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--target-dir", type=Path, default=ROOT/"work/round-vector-drop-build")
    parser.add_argument("--record", action="store_true")
    parser.add_argument("--register", action="store_true")
    args = parser.parse_args()
    image = LIB["Image"](LIB["NODE"].read_bytes())
    check(sha(image.data) == DIGEST, "target")
    _, frames = LIB["eh_frame_records"](image.data)
    with (HERE.parent/"RE-001-node115-fde-residual-ledger-s3/residual.tsv").open() as f:
        ledger = {int(r["start_va"],16):int(r["end_va"],16) for r in csv.DictReader(f,delimiter="\t")
                  if not r["same_neighbour_attribution_inference"]}
    selected = [f for f in frames if f["start"] == ROOT_VA]
    check([f["start"] for f in selected] == [ROOT_VA] and
          all(ledger[f["start"]] == f["end"] for f in selected), "FDE and S3 bounds")
    cache = args.target_dir.resolve()
    subprocess.run(CARGO.split()+["--target-dir",cache], cwd=HARNESS, check=True,
                   env=dict(os.environ, RUSTFLAGS="-Csave-temps"))
    deps = cache/"release/deps"
    frame, = selected
    rows,blob,gaps = build(image, frame, deps)
    check((rows,blob,gaps) == build(image,frame,deps), "rebuild")
    control = build(image,frame,deps,wrong=True)
    registry = load()
    data = references(image,frames,rows,blob,registry)
    files = [HARNESS/"Cargo.toml",HARNESS/"Cargo.lock",HARNESS/"bin/Cargo.toml",HERE/"carrier.rs",
             ROOT/"src/node115-base/src/l1_map.rs", BASE/"rebuild.py",
             HERE.parent/"RE-001-node115-map-choice-drops/census.py"]
    doc = dict(target_sha256=DIGEST, records=rows, data=data, cargo=CARGO, rust=RUST+"4",
               other_helpers=gaps, shifted=control, compiler=subprocess.check_output(["rustc","+1.95.0","-Vv"],text=True),
               inputs={str(p.relative_to(ROOT)):sha(p.read_bytes()) for p in files})
    record = (json.dumps(doc, separators=(",", ":"))+"\n").encode()
    if args.record:
        BIN.write_bytes(blob)
        DOC.write_bytes(record)
    check(blob == BIN.read_bytes() and record == DOC.read_bytes(), "stale replay")
    print("RE-001 #115", DIGEST, "two identical comparisons")
    windows = []
    for i,r in enumerate(rows):
        a = r["start"]
        print(hex(a), r["raw_equal_bytes"], "/", r["end"]-a, "raw,", r["equal_non_relocation_bytes"],
              "outside",len(r["relocations"]),"fields")
        if a != ROOT_VA:
            continue
        label = "core::ptr::drop_in_place layout with header, 104-byte row vector and 24-byte L1Map entries"
        windows.append(dict(id=f"node115-round-vector-drop-{a:x}", component="foundation",
            dependency="rust-core", target="node115", start=a, end=r["end"], label=label,
            source_kind="Rust 1.95.0 ThinLTO core drop glue",
            boundary_basis="Complete STT_FUNC and FDE, matching CFI and LSDA, direct callers and helper bindings",
            target_body_sha256=r["target_body_sha256"], evidence=str(DOC.relative_to(ROOT)),
            source=dict(path=str(BIN.relative_to(ROOT)), encoding="binary", offset=r["source_offset"],
                        length=r["end"]-a, body_sha256=r["source_body_sha256"]),
            relocations=dict(path=str(DOC.relative_to(ROOT)), pointer=["records",i,"relocations"])))
    print("Only 0x1d93930 registered here. Rejected shifted vector, extent, opcode and 20 destination changes.")
    for gap in gaps:
        print("Gap",hex(gap["start"]),gap["source_size"],"/",gap["target_size"])
    if args.register or not args.record:
        pins = {str(p.relative_to(ROOT)):sha(p.read_bytes()) for p in (BIN,DOC)}
        for w in windows:
            hits = [r for r in registry["windows"] if r["target"]=="node115"
                    and r["start"] < w["end"] and w["start"] < r["end"]]
            check(hits == [w] or (args.register and not hits), "overlap")
        if args.register:
            upsert_windows(windows,shard="research/byte-windows/dep-rust-core-02.json",evidence=pins)
        else:
            check(pins.items() <= registry["evidence_sha256"].items(), "pins")


if __name__ == "__main__":
    main()
