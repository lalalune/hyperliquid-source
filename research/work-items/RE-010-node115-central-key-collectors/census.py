"""RE-010 #3924. Central key collectors, unplaced rustc code only."""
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

WINDOW_PREFIX = "node115-central-key-collectors-"
HARNESS = HERE.parent / "RE-010-node115-action-dispatch-logic-byte-matches/harness"
SOURCE = HERE.parent / "RE-010-node115-asset-key-try-fold/keys.rs"
SORT = 0x26c9eb0
SELECTORS = ["one", "sel56", "sel80", "sel20", "sel16"]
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
SINGLE = [x.replace("codegen-units=4", "codegen-units=8") for x in PROBE]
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


def build(deps, selector=None):
    lib, = deps.glob("libtikv_jemallocator-*.rlib")
    source = SOURCE.read_text(encoding="utf-8")
    first = source.index("#[derive")
    last = source.index("/// Stand-in", first)
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as tmp:
        out = Path(tmp)
        types = source[first:last] + "pub fn order(keys:&mut [Key]) { keys.sort() }\n"
        probe = source[:first] + "use types::{Key, Market};\n" + source[last:]
        if selector:
            probe = probe[:probe.index("fn main()")] + "fn main() { black_box(" + selector + " as *const ()); }\n"
        (out/"types.rs").write_text(types, encoding="utf-8")
        (out/"keys.rs").write_text(probe, encoding="utf-8")
        rustc = ["rustc", "+1.95.0", *FLAGS]
        subprocess.run([*rustc, *TYPES, "types.rs"], cwd=out, check=True,
                       env=dict(os.environ, RUSTC_BOOTSTRAP="1"))
        flags = SINGLE if selector else PROBE
        subprocess.run([*rustc, *flags, "-Ldependency=" + str(deps),
                        "--extern", "tikv_jemallocator=" + str(lib), "keys.rs"], cwd=out, check=True)
        found = {}
        for path in sorted(out.glob("probe.probe.*.rcgu.o")):
            data = path.read_bytes()
            obj = unwind.Object(data)
            elf = ELFFile(io.BytesIO(data))
            for names, sc, off, n in obj.functions():
                for name in names:
                    collector = "8BTreeSet" in name and "9from_iterINt" in name and "11try_process" not in name
                    builder = "27bulk_build_from_sorted_iter" in name and "8BTreeMap" in name
                    if not (collector or builder):
                        continue
                    text = elf.get_section(sc)
                    check(off == 0 and n == text.data_size, "function extent")
                    rel = list(fields(elf, sc))
                    key = name.split(".llvm.")[0]
                    check(key not in found, "duplicate")
                    found[key] = text.data(), rel, obj.frame(sc, off)
        return found


def word(b, i):
    return struct.unpack_from("<i", b, i)[0]


def compare(start, code, raw, rel, targets):
    check(len(code) == len(raw), "extent")
    stats = byte_progress.compare(raw, code, rel)
    check(stats["relocation_qualified"], "unmatched text")
    for r, target in zip(rel, targets, strict=True):
        i = r["offset"]
        check(start+i+4+word(code, i) == target, "wrong destination")
    return stats


def callers(image, functions, baseline):
    results = []
    bodies = bytearray()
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
                   "27bulk_build_from_sorted_iter", "25insertion_sort_shift_left", "handle_error", "driftsort_main",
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
        check(marker in rel[0]["symbol"] and rel[0]["symbol"] == rel[2]["symbol"], "fold instance")
        check(unwind.cause(frame, want) == "equal", "unwind")
        stats = compare(start, code, raw, rel, destinations)
        for i in range(len(code) + 2):
            if i < len(code):
                bad = bytearray(code)
                bad[i] ^= 1
            else:
                bad = code[:-1] if i == len(code) else code + b"\0"
            try:
                compare(start, bad, raw, rel, destinations)
            except ValueError:
                continue
            raise ValueError("accepted mutation " + str(i))

        # The combined probe for this collector has the same shape, except
        # that the second and third stores initialize the cursor in reverse.
        prior, = [k for k in baseline if marker in k and "8BTreeSet" in k]
        old, old_rel, _ = baseline[prior]
        check(len(old) == len(raw) and [r["offset"] for r in old_rel] == offsets, "baseline extent")
        check("8BTreeSet" in old_rel[4]["symbol"] and "8IntoIter" in old_rel[4]["symbol"], "std builder")
        check(not byte_progress.compare(old, code, old_rel)["relocation_qualified"], "baseline unexpectedly equal")
        pos = 357 if array else 344
        diff = [i for i in range(len(raw)) if old[i] != raw[i]]
        check(diff == [pos+j for j in (2, 4, 7, 9)], "baseline mismatch")
        check(old[pos:pos+5] == raw[pos+5:pos+10] and old[pos+5:pos+10] == raw[pos:pos+5], "stores")
        results.append(dict(start=start, end=start+len(raw), caller=outer, symbol=name, comparison=stats,
                            target_hex=code.hex(), source_offset=len(bodies), source_body_sha256=sha(raw),
                            target_body_sha256=sha(code), relocations=rel, calls=destinations, slots=slots,
                            compiled_frame=frame, target_frame=want, baseline_symbol=prior,
                            baseline_hex=old.hex(), baseline_fields=old_rel, differences=diff))
        bodies.extend(raw)
    for i in range(3, 10):
        check(len({row["relocations"][i]["symbol"] for row in results}) == 1, "common callee")
    # The slice instances share non-field bytes. Rebinding their fold
    # destinations to another row must fail even when every opcode agrees.
    for row in results[1:]:
        for other in results[1:]:
            if row == other:
                continue
            try:
                compare(row["start"], bytes.fromhex(row["target_hex"]),
                        functions[row["symbol"]][0], row["relocations"], other["calls"])
            except ValueError:
                continue
            raise ValueError("accepted sibling fold")
    return results, bytes(bodies)


def peers(image, records, bodies):
    counts = {}
    for row in records[:2]:
        size = row["end"] - row["start"]
        off = row["source_offset"]
        raw = bodies[off:off+size]
        candidates = sorted(addr for addr, f in image.fdes.items() if f["end"] - addr == size)
        hits = [addr for addr in candidates if byte_progress.compare(
            raw, image.body(addr, size), row["relocations"])["relocation_qualified"]]
        check(hits == [r["start"] for r in records if r["end"] - r["start"] == size], "other peers")
        counts[size] = dict(same_extent=len(candidates), matches=hits)
    return counts


def build_delta(records, bodies_sha, census_sha):
    base = HERE.relative_to(ROOT).as_posix()
    bodies, census = base + "/bodies.bin", base + "/census.json"
    windows = []
    for i, row in enumerate(records):
        start, end = row["start"], row["end"]
        windows.append(dict(
            id=WINDOW_PREFIX + format(start, "x"), label="Central key set collector",
            component="foundation", dependency="rust-alloc", target="node115",
            start=start, end=end, target_body_sha256=row["target_body_sha256"],
            boundary_basis="Complete #115 FDE, set collectors, rustc symbol and unwind",
            source_kind="Rust 1.95.0 BTreeSet::from_iter specialization", evidence=census,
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
    result = {}
    for selector in SELECTORS:
        functions = build(deps, selector)
        check(functions == build(deps, selector), "repeat build")
        for name, data in functions.items():
            check(result.setdefault(name, data) == data, "inconsistent common function")
    paths, raw = callers(image, result, build(deps))
    matches = peers(image, paths, raw)
    bulk = image.frame(0x243c400)
    builder = image.body(0x243c400, bulk["range"])
    check(sha(builder) == "7e21dbdab22431035af5ca3885a525cbcd5b8794568a249581f0b01bab5d56ff", "builder")
    check(builder[0xc8:0xcf] == bytes.fromhex("4889c3498b7610") and
          builder[0xd4:0xdb] == bytes.fromhex("498b3e48c1e604"), "cursor cleanup")
    # Check the same-build bulk constructor as a dependency, without
    # registering it again. Keep the append implementation out of scope.
    symbol = paths[0]["relocations"][4]["symbol"]
    built, rel, frame = result[symbol]
    check(unwind.cause(frame, bulk) == "equal", "builder frame")
    dests = [0x64df480, 0x1d0ad90, 0x64df490, 0x64df4a0, 0x63f0a50]
    tokens = ["_rjem_malloc", "append", "18handle_alloc_error", "_rjem_sdallocx", "_Unwind_Resume"]
    for r, offset, kind, token in zip(rel, [20, 150, 194, 223, 231], [9, 4, 9, 9, 4], tokens, strict=True):
        check((r["offset"], r["kind"], r["addend"]) == (offset, kind, -4) and token in r["symbol"],
              "builder field")
    check(image.slots[0x64df490] == "0x141e251", "allocation error slot")
    builder_stats = compare(0x243c400, builder, built, rel, dests)
    aux = dict(start=0x243c400, source_hex=built.hex(), symbol=symbol, relocations=rel, calls=dests,
               compiled_frame=frame, target_frame=bulk, comparison=builder_stats)
    rust = subprocess.check_output(["rustc", "+1.95.0", "-Vv"], text=True)
    doc = dict(target_sha256=x86_115.SHA256, rust=rust, flags=FLAGS, types=TYPES, probe=PROBE,
               source_sha256=sha(SOURCE.read_bytes()), lock_sha256=sha((HARNESS/"Cargo.lock").read_bytes()),
               selectors=SELECTORS, single=SINGLE, records=paths, builder=aux,
               extent_peers=matches, builder_sha256=sha(builder), builder_hex=builder.hex())
    for file, data in [("census.json", (json.dumps(doc, indent=2, default=bytes.hex)+"\n").encode()),
                       ("bodies.bin", raw)]:
        if args.write:
            (HERE/file).write_bytes(data)
        check((HERE/file).read_bytes() == data, file)
    print(HERE.name, x86_115.SHA256, sys.version.split()[0], capstone.__version__, elftools.__version__)
    print(rust.strip())
    for row in paths:
        print(hex(row["caller"]), hex(row["start"]), hex(row["end"]), "raw",
              row["comparison"]["raw_equal_bytes"], "baseline differences", row["differences"])
    print("Shared 0x243c400 builder", builder_stats["raw_equal_bytes"], "raw, 215/215 outside five fields, frame equal")
    print("Same-extent FDE search", matches)
    print("Rejected all 12 wrong sibling bindings")
    print("Two identical builds, equal frames, 50 checked fields")
    print("Rejected", len(raw), "byte mutations and 10 extent errors")


if __name__ == "__main__":
    main()
