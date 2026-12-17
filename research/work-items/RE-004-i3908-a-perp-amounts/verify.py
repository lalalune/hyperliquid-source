"""Static comparison for the #115 perpetual name and amount collection."""
import argparse
import json
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from byte_progress import compare, digest, require
from fde_extents import fde_extents

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
FOLD, COLLECT, DROP = 0x37BF640, 0x3D6EDD0, 0x3D963B0
TABLE, LOCATION = 0x7C8B68, 0x64768A8
# Ordered object symbols and reference VAs. These are checks on compiler output.
BINDINGS = {
    FOLD: [("DECIMAL_DIVISORS", TABLE), ("_rjem_malloc", 0x64DF480),
           ("memcpy", 0x64DF508), ("Location", LOCATION),
           ("option13unwrap_failed", 0x64DF830), ("raw_vec12handle_error", 0x64DF498),
           ("_Unwind_Resume", 0x63F0A50)],
    COLLECT: [("raw_vec12handle_error", 0x64DF498), ("_rjem_malloc", 0x64DF480),
              ("4fold", FOLD), ("raw_vec12handle_error", 0x64DF498),
              ("drop_in_place", DROP), ("_Unwind_Resume", 0x63F0A50)],
    DROP: [("_rjem_sdallocx", 0x64DF4A0), ("_rjem_sdallocx", 0x64DF4A0)],
}
GOT = {0x64DF480: 0x6355830, 0x64DF830: 0x1680C10, 0x64DF498: 0x141E264,
       0x64DF4A0: 0x635DE30, 0x64DF508: "memcpy", 0x64EE178: "_Unwind_Resume",
       LOCATION: 0x437DF7}
TRIPLE = "x86_64-unknown-linux-gnu"
TOOLCHAIN = "rustc 1.95.0 (59807616e 2026-04-14)"


def destination(body, start, offset):
    return start + offset + 4 + struct.unpack_from("<i", body, offset)[0]


def check_body(start, compiled, captured, rows, symbols):
    require(len(rows) == len(symbols) == len(BINDINGS[start]), "reference count")
    for r, symbol, (role, va) in zip(rows, symbols, BINDINGS[start]):
        kind = 2 if va in (TABLE, LOCATION) else 9 if va in GOT else 4
        require(r["kind"] == kind and r["addend"] == -4 and r["width"] == 4, "relocation type")
        require(role in symbol, "wrong source reference")
        require(destination(captured, start, r["offset"]) == va, "wrong target reference")
    result = compare(compiled, captured, rows)
    require(result["relocation_qualified"], "instruction mismatch")
    return result


def check_table(data, compiled_hash):
    require(len(data) == 2048 and digest(data) == compiled_hash, "divisor digest")
    value = 1.0
    for entry, in struct.iter_unpack("<d", data):
        require(value == entry, "divisor recurrence")
        value *= 10.0


def static_data(data):
    from elf_index import sections
    sec = {s["name"]: s for s in sections(data)}

    def payload(name):
        s = sec[name]
        return data[s["offset"]:s["offset"] + s["size"]]

    dynsym, names = payload(".dynsym"), payload(".dynstr")
    resolved = {}
    for name in (".rela.dyn", ".rela.plt"):
        for va, info, addend in struct.iter_unpack("<QQq", payload(name)):
            if va not in GOT:
                continue
            if info == 8:
                resolved[va] = addend
            else:
                require(info & 0xffffffff in (6, 7) and addend == 0, "import relocation")
                off = struct.unpack_from("<I", dynsym, (info >> 32) * 24)[0]
                resolved[va] = names[off:names.index(0, off)].decode()
    require(resolved == GOT, "dynamic reference mismatch")
    plt = data[0x63F0A50-4096:0x63F0A56-4096]
    require(plt[:2] == b"\xff\x25" and destination(plt, 0x63F0A50, 2) == 0x64EE178, "resume PLT")
    size, line, col = struct.unpack_from("<QII", data, LOCATION - 8192 + 8)
    location = [data[resolved[LOCATION]:resolved[LOCATION]+size].decode(), line, col]
    require(location == ["l1/src/perp_meta.rs", 163, 38], "panic location")
    require(data[0x46E992:0x46E992+43] == b"called `Option::unwrap()` on a `None` value", "unwrap")
    return dict(dynamic={hex(k): hex(v) if isinstance(v, int) else v for k,v in resolved.items()},
                panic_location=location)


def extract(release):
    from elftools.elf.elffile import ELFFile
    functions = {}
    for path in sorted((release / "deps").glob("assets_a_fold_bin-*assets_a_fold_l1-*.o")):
        with path.open("rb") as f:
            elf = ELFFile(f)
            syms = elf.get_section_by_name(".symtab")
            for sym in syms.iter_symbols():
                name = sym.name
                if sym["st_info"]["type"] != "STT_FUNC" or not sym["st_size"]:
                    continue
                if "adapters..map..Map" in name and "4fold" in name:
                    start = FOLD
                elif "SpecFromIterNested" in name and "9from_iter" in name:
                    start = COLLECT
                elif "drop_in_place" in name and "Vec" in name and "String" in name and "f64" in name:
                    start = DROP
                else:
                    continue
                sec = elf.get_section(sym["st_shndx"])
                require(start not in functions and sym["st_value"] == 0 and
                        sym["st_size"] == sec.data_size, "ambiguous symbol or extent")
                rows, symbols = [], []
                for r in elf.get_section_by_name(".rela" + sec.name).iter_relocations():
                    ref = syms.get_symbol(r["r_info_sym"])
                    rows.append(dict(offset=r["r_offset"], kind=r["r_info_type"],
                                     addend=r["r_addend"], width=4))
                    if ref.name.startswith("anon."):
                        loc = elf.get_section(ref["st_shndx"])
                        _, length, line, col = struct.unpack("<QQII", loc.data())
                        pointer, = elf.get_section_by_name(".rela" + loc.name).iter_relocations()
                        require(pointer["r_offset"] == pointer["r_addend"] == 0 and
                                pointer["r_info_type"] == 1, "source location pointer")
                        source = syms.get_symbol(pointer["r_info_sym"])
                        file = elf.get_section(source["st_shndx"]).data()[:length].decode()
                        require(file.endswith("/perp_amounts.rs"), "unexpected panic file")
                        symbols.append("Location")
                        panic = [file, line, col]
                    else:
                        symbols.append(ref.name)
                functions[start] = (sec.data(), name, rows, symbols)
    require(set(functions) == set(BINDINGS), "missing compiler body")
    for idx, start in ((2, FOLD), (4, DROP)):
        require(functions[COLLECT][3][idx] == functions[start][1], "compiler call graph")
    with (release / "assets_a_fold_bin").open("rb") as f:
        elf = ELFFile(f)
        def linked(name):
            sym, = elf.get_section_by_name(".symtab").get_symbol_by_name(name)
            f.seek(next(elf.address_offsets(sym["st_value"])))
            return f.read(sym["st_size"])
        table = linked(functions[FOLD][3][0])
        helpers = {symbol: linked(symbol) for start in (FOLD, DROP)
                   for symbol, (_, va) in zip(functions[start][3], BINDINGS[start])
                   if va in GOT and va != LOCATION and isinstance(GOT[va], int)}
    return functions, panic, digest(table), helpers


def audit(data, built, meta):
    require(digest(data) == SHA and len(data) == 105896032, "wrong node")
    _, fdes, _ = fde_extents(data)
    fdes = {f["start"]: f for f in fdes if f["section"] == ".text"}
    target = static_data(data)
    check_table(data[TABLE:TABLE+2048], meta["table_sha256"])
    for row in meta["functions"]:
        start, offset = row["start"], row["offset"]
        require(row["fde"] == fdes[start], "FDE mismatch")
        end = fdes[start]["end"]
        captured = data[start-4096:end-4096]
        compiled = built[offset:offset+len(captured)]
        result = check_body(start, compiled, captured, row["relocations"], row["symbols"])
        require(row["comparison"] == result and row["compiled_sha256"] == digest(compiled)
                and row["target_sha256"] == digest(captured), "comparison mismatch")
        print(hex(start), result["bytes"], "bytes,", result["raw_equal_bytes"],
              "raw equal,", len(result["non_relocation_difference_offsets"]), "non-relocation differences")
    require(meta["target"] == target and meta["sha256"] == SHA, "target evidence")
    require([row["start"] for row in meta["functions"]] == list(BINDINGS), "body inventory")


def build_records(data, release):
    functions, panic, table_hash, helpers = extract(release)
    _, fdes, _ = fde_extents(data)
    fdes = {f["start"]: f for f in fdes if f["section"] == ".text"}
    out = dict(component="assets", work_item=HERE.name, sha256=SHA, toolchain=TOOLCHAIN,
               target=static_data(data), compiled_panic_location=panic,
               table_sha256=table_hash, functions=[], helper_checks=[])
    bodies = b""
    for start, bindings in BINDINGS.items():
        body, name, rows, symbols = functions[start]
        target = data[start-4096:fdes[start]["end"]-4096]
        result = check_body(start, body, target, rows, symbols)
        out["functions"].append(dict(start=start, fde=fdes[start], offset=len(bodies),
            compiled_sha256=digest(body), target_sha256=digest(target), symbol=name,
            symbols=symbols, destinations=[hex(va) for _, va in bindings],
            relocations=rows, comparison=result))
        bodies += body
        for symbol, (_, va) in zip(symbols, bindings):
            if symbol not in helpers:
                continue
            entry = GOT[va]
            native = data[entry-4096:fdes[entry]["end"]-4096]
            helper = helpers.pop(symbol)
            require(len(native) == len(helper), "helper extent: " + symbol)
            out["helper_checks"].append(dict(symbol=symbol, entry=hex(entry), size=len(helper),
                compiled_sha256=digest(helper), target_sha256=digest(native),
                raw_differences=[i for i,(x,y) in enumerate(zip(native, helper)) if x != y]))
    return bodies, out


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--rebuild", action="store_true")
    parser.add_argument("--generate", action="store_true", help="regenerate from a clean offline build")
    args = parser.parse_args()
    data = (ROOT / "artifacts/node/115/hl-node").read_bytes()
    require(digest(data) == SHA, "wrong node")
    binary, records = HERE / "bodies.bin", HERE / "records.json"
    if args.rebuild or args.generate:
        version = subprocess.check_output(["rustc", "+1.95.0", "-V"], text=True).strip()
        require(version == TOOLCHAIN, "rustc version")
        (ROOT / "work").mkdir(exist_ok=True)
        with tempfile.TemporaryDirectory(dir=ROOT / "work") as tmp:
            subprocess.run(["cargo", "+1.95.0", "build", "--release", "--target", TRIPLE,
                            "--offline", "--locked"], cwd=HERE / "harness", check=True,
                           env=dict(os.environ, CARGO_TARGET_DIR=tmp, RUSTFLAGS="-C save-temps"))
            built, meta = build_records(data, Path(tmp) / TRIPLE / "release")
        if args.generate:
            audit(data, built, meta)
            binary.write_bytes(built)
            records.write_text(json.dumps(meta, indent=2) + "\n")
        require(built == binary.read_bytes() and meta == json.loads(records.read_text()), "rebuild drift")
        print(version, "offline rebuild OK")
    audit(data, binary.read_bytes(), json.loads(records.read_text()))


if __name__ == "__main__":
    main()
