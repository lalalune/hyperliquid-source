"""RE-001 #3929 static JSON result destruction over two L1Map row sizes."""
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
FREE, RESUME, ERROR = 0x64df4a0, 0x63f0a50, 0x1daeb80
# Symbol fragment, tree drain, caller and sites, row stride and offset.
ROOTS = {
    0x1d93090: ("5L1MapyAyj16_", 0x2446d20, 0x1f79e50,
                [0x1f7ad79, 0x1f7ad8b, 0x1f7ad9d, 0x1f7adaf], 184, 0),
    0x1d947f0: ("5L1MapyAyj4_", 0x2444fa0, 0x1f955b0,
                [0x1f962dd, 0x1f962ef, 0x1f96301, 0x1f96313], 40, 0),
    0x1d9bf00: ("7carrier5Entry", 0x2444fa0, 0x1de0560,
                [0x1de09ed, 0x1de09ff], 40, 24),
    0x1da98f0: ("7carrier4Wide", 0x244ea80, 0x1dcb940,
                [0x1dcbd6f, 0x1dcbd7e], 112, 24),
}
BIN, DOC = HERE/"bodies.bin", HERE/"census.json"


def sha(b):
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
        check(lsda.name == ".gcc_except_table."+name and len(lsda.data()) == 16, "LSDA reference")
        at = frame["lsda"]
        check(image.data[at:at+16] == lsda.data(), "LSDA")
        src = COMMON["frame_at"](elf.get_section_by_name(".eh_frame").data(), off-8)
        dst = COMMON["frame_at"](image.data, frame["fde"])
        check(src[12:17] == dst[12:17] == struct.pack("<IB", size, 4)
              and src[21:].rstrip(bytes(1)) == dst[21:].rstrip(bytes(1)), "CFI")
        return dict(source=src.hex(), target=dst.hex(), lsda=lsda.data().hex())


def build(image, selected, deps, units, err_frame):
    jem, = deps.glob("libtikv_jemallocator-*.rlib")
    with tempfile.TemporaryDirectory(dir=ROOT/"work") as tmp:
        flags = ["--cfg","wide"] if selected[0]["start"] == 0x1da98f0 else []
        subprocess.run((RUST+str(units)).split()+flags+["-L", f"dependency={deps}", "--extern",
                       f"tikv_jemallocator={jem}", "carrier.rs", "--out-dir", tmp], cwd=HERE, check=True)
        funcs = {}
        for obj in Path(tmp).glob("carrier.carrier.*.rcgu.o"):
            for name, body, refs in LIB["read_object"](obj)[0]:
                check(name not in funcs, "ambiguous definition")
                funcs[name] = (obj, body, refs)
        rows, blob = [], b""
        for frame in selected:
            a = frame["start"]
            tag, tree, caller, sites, stride, offset = ROOTS[a]
            name, = [s for s in funcs if "13drop_in_place" in s and tag in s and "6result6Result" in s]
            obj, src, refs = funcs[name]
            raw = image.body(a)
            check(len(src) == len(raw) == frame["end"] - a and len(refs) == 5, "extent or references")
            fields = [r for r,_ in refs]
            metrics = LIB["compare"](src, raw, fields)
            if units == 1:
                check(not metrics["relocation_qualified"], "one-unit control")
                rows.append(dict(start=a, source_body_sha256=sha(src), **metrics))
                continue
            check(metrics["relocation_qualified"], "non-relocation mismatch")
            targets = [ERROR, FREE, tree, FREE, RESUME]
            helpers = []
            for (field, (kind, sym)), target, expected in zip(
                    refs, targets, ["7carrier4Code","_rjem_sdallocx","dying_next","_rjem_sdallocx","_Unwind_Resume"],
                    strict=True):
                pos = field["offset"]
                check(kind == "symbol" and expected in sym and field["width"] == 4
                      and field["kind"] == (9 if target == FREE else 4)
                      and field["addend"] == -4 and src[pos:pos+4] == bytes(4), "object operand")
                COMMON["destination"](raw, a, pos, target)
                bad = bytearray(raw)
                bad[pos] ^= 1
                try:
                    COMMON["destination"](bad, a, pos, target)
                except ValueError:
                    pass
                else:
                    raise ValueError("accepted redirected operand")
                if target in (ERROR,tree):
                    code = funcs[sym][1]
                    native = image.body(target)
                    if target == ERROR:
                        check(len(code) == len(native) == 242, "error code")
                    else:
                        check(len(code) == (922 if stride == 112 else 942) and len(native) == 938, "tree helper gap")
                    helpers.append(dict(symbol=sym, start=target, size=len(code), native_size=len(native),
                                        source_sha256=sha(code), target_sha256=sha(native)))
            for bad in (raw[:-1], bytes([raw[0]^1])+raw[1:]):
                try:
                    result = LIB["compare"](src, bad, fields)
                except ValueError:
                    continue
                check(not result["relocation_qualified"], "accepted opcode or extent change")
            rows.append(dict(**frame, symbol=name, stride=stride, map_offset=offset,
                             source_body_sha256=sha(src), target_body_sha256=sha(raw), source_offset=len(blob),
                             relocations=fields, destinations=targets, helpers=helpers,
                             unwind=unwind(obj,name,frame,image), **metrics))
            blob += src
        error = {}
        if units == 2:
            symbol, = {r["helpers"][0]["symbol"] for r in rows}
            path, code, refs = funcs[symbol]
            native = image.body(ERROR)
            fields = [r for r,_ in refs]
            targets = [FREE]*4+[RESUME]
            for (field, (kind, sym)), dest in zip(refs,targets,strict=True):
                check(field["kind"] == (9 if dest == FREE else 4) and field["width"] == 4
                      and field["addend"] == -4 and kind == "symbol"
                      and sym == ("_rjem_sdallocx" if dest == FREE else "_Unwind_Resume"), "error operands")
                COMMON["destination"](native,ERROR,field["offset"],dest)
            metrics = LIB["compare"](code,native,fields)
            check(metrics["relocation_qualified"], "error drop instructions")
            error = dict(**err_frame, symbol=symbol, source_offset=len(blob), source_body_sha256=sha(code),
                         target_body_sha256=sha(native), relocations=fields, destinations=targets,
                         unwind=unwind(path,symbol,err_frame,image), **metrics)
            blob += code
        return rows, blob, error


def references(image, frames, rows, blob, registry):
    node = ELFFile(BytesIO(image.data))
    section = node.get_section_by_name(".text")
    text, base = section.data(), section["sh_addr"]
    for r in rows:
        a = r["start"]
        _, _, caller, sites, _, _ = ROOTS[a]
        refs = COMMON["incoming"](text, base, a, frames)
        check([(x["caller"],x["site"],x["opcode"]) for x in refs] ==
              [(caller,site,"call") for site in sites], "caller xrefs")
        pos = r["source_offset"]
        peers = COMMON["twins"](text, base, blob[pos:pos+r["end"]-a], r["relocations"], frames)
        check([p["start"] for p in peers] == ([a,0x1daa540] if a == 0x1da98f0 else [a]), "unexpected twin")
        r.update(callers=refs, peers=peers)

    dyn = {s:v for s,t,v in struct.iter_unpack("<QQq",node.get_section_by_name(".rela.dyn").data()) if t == 8}
    check(dyn[FREE] == 0x635de30, "sdallocx")
    at, = node.address_offsets(RESUME)
    stub = image.data[at:at+6]
    slot = COMMON["rel32"](stub,RESUME,2)
    plt, = [r for r in node.get_section_by_name(".rela.plt").iter_relocations()
            if r["r_offset"] == slot and r["r_info_type"] == 7]
    check(stub[:2] == b"\xff\x25" and node.get_section_by_name(".dynsym").get_symbol(
          plt["r_info_sym"]).name == "_Unwind_Resume", "unwind import")
    # Independent linked evidence for the three destinations. No new helper credit.
    linked = {}
    for a, label in [(ERROR,"ErrorCode"),(0x2446d20,"dying_next"),(0x2444fa0,"dying_next"),(0x244ea80,"dying_next")]:
        w, = [w for w in registry["windows"] if w["target"] == "node115" and w["start"] == a]
        src = w["source"]
        pos = src["offset"]
        code = (ROOT/src["path"]).read_bytes()[pos:pos+src["length"]]
        check(label in w["label"] and code == image.body(a) and sha(code) == src["body_sha256"]
              == w["target_body_sha256"], "linked helper comparison")
        linked[w["id"]] = src
    return dict(sdallocx=dyn[FREE], unwind_stub=stub.hex(), unwind_slot=slot, linked=linked)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--target-dir", type=Path, default=ROOT/"work/json-map-result-build")
    parser.add_argument("--record", action="store_true")
    parser.add_argument("--register", action="store_true")
    args = parser.parse_args()
    image = LIB["Image"](LIB["NODE"].read_bytes())
    check(sha(image.data) == DIGEST, "target")
    _, frames = LIB["eh_frame_records"](image.data)
    with (HERE.parent/"RE-001-node115-fde-residual-ledger-s3/residual.tsv").open() as f:
        ledger = {int(r["start_va"],16):int(r["end_va"],16) for r in csv.DictReader(f,delimiter="\t")
                  if not r["same_neighbour_attribution_inference"]}
    selected = [f for f in frames if f["start"] in ROOTS]
    check([f["start"] for f in selected] == list(ROOTS) and
          all(ledger[f["start"]] == f["end"] for f in selected), "FDE and S3 bounds")
    cache = args.target_dir.resolve()
    subprocess.run(CARGO.split()+["--target-dir",cache], cwd=HARNESS, check=True,
                   env=dict(os.environ, RUSTFLAGS="-Csave-temps"))
    deps = cache/"release/deps"
    err_frame, = [f for f in frames if f["start"] == ERROR]
    def combined(units):
        rows, blob, error = build(image, selected[:3], deps, units, err_frame)
        wide, second, other = build(image, selected[3:], deps, units, err_frame)
        if units == 2:
            check(blob[-242:] == second[-242:] and error["target_body_sha256"] == other["target_body_sha256"],
                  "common error helper")
            wide[0]["source_offset"] = len(blob)-242
            error["source_offset"] += len(second)-242
            blob = blob[:-242]+second
        return rows+wide, blob, error
    rows, blob, error = combined(2)
    check((rows,blob,error) == combined(2), "rebuild")
    controls, _, _ = combined(1)
    registry = load()
    data = references(image,frames,rows,blob,registry)
    files = [HARNESS/"Cargo.toml",HARNESS/"Cargo.lock",HARNESS/"bin/Cargo.toml",HERE/"carrier.rs",
             ROOT/"src/node115-base/src/l1_map.rs", BASE/"rebuild.py",
             HERE.parent/"RE-001-node115-map-choice-drops/census.py"]
    doc = dict(target_sha256=DIGEST, records=rows, data=data, cargo=CARGO, rust=RUST,
               error_drop=error, one_unit=controls, compiler=subprocess.check_output(["rustc","+1.95.0","-Vv"],text=True),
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
        print(hex(a), r["raw_equal_bytes"], "/", r["end"]-a, "raw,", r["equal_non_relocation_bytes"],
              "outside 5 fields, calls",len(r["callers"]), "one-unit raw",controls[i]["raw_equal_bytes"], flush=True)
        label = (f"core::ptr::drop_in_place Result with L1Map at +{r['map_offset']}, "
                 f"{r['stride']}-byte rows and boxed error (layout representatives)")
        windows.append(dict(id=f"node115-json-map-result-drop-{a:x}", component="foundation",
            dependency="rust-core", target="node115", start=a, end=r["end"], label=label,
            source_kind="Rust 1.95.0 ThinLTO core drop glue",
            boundary_basis="Complete STT_FUNC and FDE, matching CFI and LSDA, direct callers and helper bindings",
            target_body_sha256=r["target_body_sha256"], evidence=str(DOC.relative_to(ROOT)),
            source=dict(path=str(BIN.relative_to(ROOT)), encoding="binary", offset=r["source_offset"],
                        length=r["end"]-a, body_sha256=r["source_body_sha256"]),
            relocations=dict(path=str(DOC.relative_to(ROOT)), pointer=["records",i,"relocations"])))
    print("Existing error drop",hex(ERROR),error["raw_equal_bytes"],"/ 242 raw, no credit", flush=True)
    print("Rejected truncation, flipped opcodes, all 20 operand redirects and four equal-length controls", flush=True)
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
