"""RE-010 #3924. Central key insertion sort, unplaced rustc code only."""
import argparse
import hashlib
import io
import json
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

import capstone
import elftools
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import byte_progress
import unwind_compare_115 as unwind
import x86_115

WINDOW_PREFIX = "node115-central-key-sort-"
HARNESS = HERE.parent / "RE-010-node115-action-dispatch-logic-byte-matches/harness"
SOURCE = HERE.parent / "RE-010-node115-asset-key-try-fold/keys.rs"
SORT, TABLE = 0x26c9eb0, 0x5f34a0
# try_process, collect, fold, closure marker
PATHS = [
    (0x2785b80, 0x22be440, 0x294c940, "3one0"),
    (0x27848b0, 0x22be660, 0x294e4c0, "5sel560"),
    (0x2784740, 0x22be870, 0x294c090, "5sel800"),
    (0x2785a10, 0x22bf1a0, 0x294c780, "5sel200"),
    (0x27852b0, 0x22c1390, 0x294d440, "5sel160"),
]
FLAGS = ["--edition=2021", "-O", "-Coverflow-checks=yes"]
TYPES = ["--crate-type=rlib", "-Zshare-generics=yes", "-Ccodegen-units=16", "-Cembed-bitcode=yes"]
PROBE = ["-Csymbol-mangling-version=v0", "--crate-type=bin", "--emit=obj", "--crate-name=probe", "--cfg", "timed", "-Clto=thin",
         "-Ccodegen-units=4", "-Cllvm-args=--inline-threshold=145", "--extern", "types=libtypes.rlib"]
check = unwind.require


def sha(b):
    return hashlib.sha256(b).hexdigest()


def fields(elf, sc):
    rel = elf.get_section_by_name(".rela" + elf.get_section(sc).name)
    check(rel["sh_info"] == sc, "relocation owner")
    syms = elf.get_section(rel["sh_link"])
    for r in rel.iter_relocations():
        sym = syms.get_symbol(r["r_info_sym"])
        name = sym.name or elf.get_section(sym["st_shndx"]).name
        yield dict(offset=r["r_offset"], width=4, kind=r["r_info_type"],
                   symbol=name.split(".llvm.")[0], addend=r["r_addend"])


def build(deps):
    lib, = deps.glob("libtikv_jemallocator-*.rlib")
    source = SOURCE.read_text(encoding="utf-8")
    first = source.index("#[derive")
    last = source.index("/// Stand-in", first)
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as tmp:
        out = Path(tmp)
        (out/"types.rs").write_text(source[first:last] + "pub fn order(keys:&mut [Key]) { keys.sort() }\n", encoding="utf-8")
        (out/"keys.rs").write_text(source[:first] + "use types::{Key, Market};\n" + source[last:], encoding="utf-8")
        rustc = ["rustc", "+1.95.0", *FLAGS]
        subprocess.run([*rustc, *TYPES, "types.rs"], cwd=out, check=True,
                       env=dict(os.environ, RUSTC_BOOTSTRAP="1"))
        subprocess.run([*rustc, *PROBE, "-Ldependency=" + str(deps),
                        "--extern", "tikv_jemallocator=" + str(lib), "keys.rs"], cwd=out, check=True)
        found = {}
        for path in sorted(out.glob("probe.probe.*.rcgu.o")):
            data = path.read_bytes()
            obj = unwind.Object(data)
            elf = ELFFile(io.BytesIO(data))
            for names, sc, off, n in obj.functions():
                for name in names:
                    sort = "25insertion_sort_shift_left" in name
                    if not sort and not ("8BTreeSet" in name and "9from_iterINt" in name and "11try_process" not in name):
                        continue
                    text = elf.get_section(sc)
                    check(off == 0 and n == text.data_size, "function extent")
                    rel = list(fields(elf, sc))
                    key = name.split(".llvm.")[0]
                    if sort:
                        ro, = [i for i, s in enumerate(elf.iter_sections())
                               if s.name.split(".llvm.")[0] == ".rodata." + key]
                        check(elf.get_section(ro).data() == bytes(60), "table size or contents")
                        found["tables"] = list(fields(elf, ro))
                    check(key not in found, "duplicate")
                    found[key] = text.data(), rel, obj.frame(sc, off)
        return found


def word(b, i):
    return struct.unpack_from("<i", b, i)[0]


def compare(code, ro, name, raw, rel, rows):
    check(len(code) == len(raw) == 611 and len(ro) == 60, "extent")
    stats = byte_progress.compare(raw, code, rel)
    check(stats["relocation_qualified"], "unmatched text")
    for r, (pos, add) in zip(rel, [(0x58, -4), (0x126, 36), (0x1b7, 16)], strict=True):
        check(r == dict(offset=pos, width=4, kind=2, addend=add, symbol=".rodata." + name), "PC32")
        check(raw[pos:pos+4] == bytes(4) and SORT+pos+word(code, pos) == TABLE+add, "table base")
    d = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    ins = {i for i, _, _, _ in d.disasm_lite(code, 0)}
    for i, r in zip(range(0, 60, 4), rows, strict=True):
        case = r["addend"] - i % 20
        check((r["offset"], r["kind"], r["symbol"]) == (i, 2, ".text."+name), "table symbol")
        check(case in ins and SORT+case == TABLE+i-i%20+word(ro, i), "table case")
    return stats


def callers(image, functions, sort):
    # Keep the four differing non-relocation bytes per function as a negative result.
    results = []
    for outer, start, fold, marker in PATHS:
        array = marker == "3one0"
        outer_body = image.body(outer, image.frame(outer)["range"])
        check(outer_body[0x3b] == 0xe8 and outer + 0x40 + word(outer_body, 0x3c) == start, "try_process")
        name, = [k for k in functions if marker in k and "8BTreeSet" in k]
        raw, rel, frame = functions[name]
        want = image.frame(start)
        code = image.body(start, want["range"])
        check(len(raw) == len(code) == (529 if array else 516), "collect extent")
        offsets = ([0x41, 0x7a, 0x108, 0x142, 0x182, 0x1b2, 0x1c4, 0x1d5, 0x205, 0x20d] if array
                   else [0x3a, 0x73, 0xf8, 0x135, 0x175, 0x1a5, 0x1b7, 0x1c8, 0x1f8, 0x200])
        destinations = [fold, 0x64df480, fold, 0x231e050, 0x243c400, SORT,
                        0x64df498, 0x64e4e10, 0x64df4a0, 0x63f0a50]
        symbols = ["8try_fold", "_rjem_malloc", "8try_fold", "do_reserve_and_handle",
                   "16from_sorted_iter", sort, "handle_error", "driftsort_main",
                   "_rjem_sdallocx", "_Unwind_Resume"]
        slots = {0x64df480: 0x6355830, 0x64df498: 0x141e264, 0x64e4e10: 0x36ef540, 0x64df4a0: 0x635de30}
        for r, i, dest, token in zip(rel, offsets, destinations, symbols, strict=True):
            check(token in r["symbol"] and (r["offset"], r["kind"], r["addend"]) ==
                  (i, 9 if dest in slots else 4, -4), "operand")
            check(start+i+4+word(code, i) == dest, "collect call")
            if dest in slots:
                check(image.slots[dest] == hex(slots[dest]), "slot")
            elif dest != 0x63f0a50:
                check(image.frame(dest)["range"] > 0, "call FDE")
        check(rel[5]["symbol"] == sort and rel[0]["symbol"] == rel[2]["symbol"], "shared symbol")
        stats = byte_progress.compare(raw, code, rel)
        mask = {i for o in offsets for i in range(o, o+4)}
        diff = [i for i in range(len(raw)) if i not in mask and raw[i] != code[i]]
        pos = 357 if array else 344
        check(diff == [pos+j for j in (2, 4, 7, 9)] and not stats["relocation_qualified"], "residual")
        check(raw[pos:pos+5] == code[pos+5:pos+10] and raw[pos+5:pos+10] == code[pos:pos+5], "stores")
        results.append(dict(start=start, end=start+len(raw), caller=outer, name=name, comparison=stats,
                            target_hex=code.hex(), source_hex=raw.hex(), differences=diff, fields=rel,
                            calls=destinations, unwind=unwind.cause(frame, want), compiled_frame=frame,
                            target_frame=want))
    return results


def build_delta(records, bodies_sha, census_sha):
    base = HERE.relative_to(ROOT).as_posix()
    bodies, census = base + "/bodies.bin", base + "/census.json"
    windows = []
    for i, row in enumerate(records):
        start, end = row["start"], row["end"]
        windows.append(dict(
            id=WINDOW_PREFIX + format(start, "x"), label="Central admission key insertion sort",
            component="foundation", dependency="rust-core", target="node115",
            start=start, end=end, target_body_sha256=row["target_body_sha256"],
            boundary_basis="Complete #115 FDE, set collectors, rustc symbol and unwind",
            source_kind="Rust 1.95.0 core specialization", evidence=census,
            source=dict(path=bodies, encoding="binary", offset=row["source_offset"], length=end-start,
                        body_sha256=row["source_body_sha256"]),
            relocations=dict(path=census, pointer=["records", i, "relocations"])))
    return dict(windows=windows, evidence_sha256={bodies: bodies_sha, census: census_sha})


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    (ROOT / "work").mkdir(exist_ok=True)
    image = unwind.load_target()
    check(sha(image.data) == x86_115.SHA256, "node")
    target = ROOT / "work/RE-010-node115-evm-handlers/target"
    subprocess.run(["cargo", "+1.95.0", "build", "--offline", "--release", "--locked",
                    "-j", "4", "-p", "ad_val_ref"], cwd=HARNESS, check=True,
                   env=dict(os.environ, CARGO_TARGET_DIR=str(target)))
    deps = target / "release/deps"
    result = build(deps)
    check(result == build(deps), "repeat build")
    name, = [k for k in result if "25insertion_sort_shift_left" in k]
    raw, rel, frame = result[name]
    want = image.frame(SORT)
    check(unwind.cause(frame, want) == "equal" and want["lsda"] is None, "sort unwind")
    code = image.body(SORT, want["range"])
    at = image._offset(".rodata", TABLE)
    image._offset(".rodata", TABLE+59)
    ro = image.data[at:at+60]
    args_sort = name, raw, rel, result["tables"]
    stats = compare(code, ro, *args_sort)
    for i in range(len(code)+len(ro)+2):
        data = bytearray(code+ro)
        if i < len(data):
            data[i] ^= 1
            bad = data[:611], data[611:]
        else:
            bad = (code[:-1], ro) if i == len(data) else (code+b"\0", ro)
        try:
            compare(*bad, *args_sort)
        except ValueError:
            continue
        raise ValueError("accepted mutation " + str(i))
    paths = callers(image, result, name)
    record = dict(start=SORT, end=SORT+len(raw), source_offset=0, source_body_sha256=sha(raw),
                  target_body_sha256=sha(code), target_hex=code.hex(), symbol=name, relocations=rel,
                  table_va=TABLE, target_table_hex=ro.hex(), table_fields=result["tables"],
                  comparison=stats, compiled_frame=frame, target_frame=want)
    rust = subprocess.check_output(["rustc", "+1.95.0", "-Vv"], text=True)
    doc = dict(target_sha256=x86_115.SHA256, rust=rust, flags=FLAGS, types=TYPES, probe=PROBE,
               source_sha256=sha(SOURCE.read_bytes()), lock_sha256=sha((HARNESS/"Cargo.lock").read_bytes()),
               records=[record], unmatched=paths)
    for file, data in [("census.json", (json.dumps(doc, indent=2, default=bytes.hex)+"\n").encode()),
                       ("bodies.bin", raw)]:
        if args.write:
            (HERE/file).write_bytes(data)
        check((HERE/file).read_bytes() == data, file)
    print(HERE.name, x86_115.SHA256, sys.version.split()[0], capstone.__version__, elftools.__version__)
    print(rust.strip())
    print("Two identical builds", hex(SORT), hex(SORT+611), stats["raw_equal_bytes"],
          "raw, 599/599 outside fields, equal frame, 15 cases")
    print("Rejected 611 text mutations, 60 table mutations and 2 wrong extents")
    for row in paths:
        print(hex(row["caller"]), hex(row["start"]), hex(row["end"]), "unmatched",
              row["differences"], "unwind", row["unwind"])


if __name__ == "__main__":
    main()
