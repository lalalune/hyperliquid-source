"""Rebuild the signed deque size pass and inspect #115 as ELF data only."""
import argparse
import csv
import json
from pathlib import Path
import runpy
import struct
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
ITEMS = HERE.parent
sys.path.insert(0, str(ROOT / "tools"))
import byte_progress as bp

UNWIND = runpy.run_path(str(ITEMS / "RE-005-node115-serialization-unwind-wave1/verify.py"))
MAP = ITEMS / "RE-005-node115-serialization-mapped-inventory"
MAPPED = runpy.run_path(str(MAP / "verify.py"))
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
RUSTC = "rustc 1.95.0 (59807616e 2026-04-14)"
START, WORDS, LENGTH = 0x24E8860, 0x2788050, 0x29360E0
PANIC, FORMAT = 0x1681DA0, 0x1680E80
LOC = "z_forks/bincode-fork/src/enc/write.rs"
MESSAGE = b"attempt to add with overflow"
ID = "node115-serialization-a-deque-size-24e8860"
SHARD = "research/byte-windows/serialization-a-deque-size.json"
BODIES = HERE / "bodies.bin"
RECORDS = HERE / "records.json"
check = bp.require
# Per-instruction requirements, independent of any generator of relocation metadata.
# Target VAs are checks on the ELF only. Nothing here links or edits the probes.
EDGES = {
    START: [(45, 4, LENGTH), (348, 4, WORDS), (376, 4, WORDS),
            (526, 2, 0x643B688), (532, 9, 0x64DF520)],
    WORDS: [(i, 4, LENGTH) for i in (34, 57, 80, 103)],
    LENGTH: [(145, 2, 0x6440BD8), (151, 9, 0x64DF520)],
}
SIZES = {START: 536, WORDS: 151, LENGTH: 155}


def dest(code, start, off):
    return start + off + 4 + struct.unpack_from("<i", code, off)[0]


def probe_data(exe, symbols, panic):
    """Follow linked compiler references independently, including the two panic edges."""
    elf = UNWIND["Object"](exe.read_bytes())
    sections = {elf.section_name(i): i for i in range(len(elf.sh))}
    relative = {a: v for a, k, v in struct.iter_unpack("<QQq", elf.section(sections[".rela.dyn"])) if k == 8}

    def read(va, size):
        for s in elf.sh:
            if s[1] != 8 and s[3] and s[3] <= va and va + size <= s[3] + s[5]:
                p = s[4] + va - s[3]
                return elf.data[p:p + size]
        raise ValueError("unmapped probe data")

    funcs = {name: (va, size) for name, kind, idx, va, size in elf.syms if kind == 2 and idx}
    locations = []
    for key, name in symbols.items():
        va, size = funcs[name]
        check(size == SIZES[key], "linked size")
        body = read(va, size)
        for off, kind, target in EDGES[key]:
            ref = dest(body, va, off)
            if kind == 4:
                check(ref == funcs[symbols[target]][0], "linked direct call")
            elif kind == 9:
                check(relative[ref] == funcs[panic][0], "linked panic GOT")
            else:
                n, line, col = struct.unpack("<QII", read(ref + 8, 16))
                check((read(relative[ref], n), line, col) == (LOC.encode(), 78, 9), "probe Location")
                locations.append(ref)
    check(len(set(locations)) == 1, "probe shares one Location")
    va, size = funcs[panic]
    code = read(va, size)
    check(size == 25 and read(dest(code, va, 10), 28) == MESSAGE, "probe panic literal")
    fmt, = [v for k, (v, _) in funcs.items() if k.endswith("9panicking9panic_fmt")]
    check(relative[dest(code, va, 21)] == fmt, "probe panic_fmt")
    return code.hex()


def extract(release):
    files = sorted((release / "deps").glob("probe-*.probe.*.rcgu.o"))
    check(len(files) == 2, "expected two probe codegen units")
    functions = UNWIND["obj_functions"](files)
    def one(pattern):
        result, = [f for f in functions if (f[2] == pattern if pattern in ("next_row", "count_rows") else pattern in f[2])]
        return result

    selected = {START: one("count_rows"), WORDS: one("5LimbsyEN"), LENGTH: one("18varint_u64_ordered")}
    symbols = {k: v[2] for k, v in selected.items()}
    bodies = bytearray()
    rows = []
    for va, (obj, idx, name) in selected.items():
        code = obj.section(idx)
        rel = []
        for off, kind, add, sym in obj.rel[idx]:
            symbol = obj.syms[sym][0]
            rel.append(dict(offset=off, kind=kind, addend=add, symbol=symbol))
        rows.append(dict(start=va, end=va+len(code), function=name, source_offset=len(bodies), bytes=len(code),
                         source_body_sha256=bp.digest(code), relocations=rel,
                         unwind=UNWIND["extract_frame"](obj, idx)))
        bodies.extend(code)
    obj, idx, _ = one("next_row")
    control = obj.section(idx)
    check(obj.rel[idx] and len(control) == 536, "same-size control")
    check([(a, k, b, obj.syms[s][0]) for a, k, b, s in obj.rel[idx]] ==
          [(r["offset"], r["kind"], r["addend"], r["symbol"]) for r in rows[0]["relocations"]],
          "control relocations")
    panic = rows[0]["relocations"][-1]["symbol"]
    return dict(records=rows, panic_code=probe_data(release / "probe", symbols, panic),
                negative_control=control.hex()), bytes(bodies)


def build():
    check(subprocess.check_output(["rustc", "+1.95.0", "-V"], text=True).strip() == RUSTC, "compiler")
    with tempfile.TemporaryDirectory() as out:
        subprocess.run(["cargo", "+1.95.0", "rustc", "--release", "--frozen", "--bin", "probe",
                        "--target-dir", out, "--", "-Csave-temps", "-Csymbol-mangling-version=v0"],
                       cwd=HERE / "harness", check=True)
        return extract(Path(out) / "release")


def target():
    data = (ROOT / "artifacts/node/115/hl-node").read_bytes()
    check(len(data) == 105896032 and bp.digest(data) == SHA, "node #115")
    return UNWIND["Target"](data), MAPPED["_load_ownership"]().Image(data)


def bindings(image, va, code, rel, symbols):
    check(len(rel) == len(EDGES[va]), "edge count")
    result = []
    for r, (off, kind, expected) in zip(rel, EDGES[va]):
        check((r["offset"], r["kind"], r["addend"]) == (off, kind, -4), "relocation field")
        actual = dest(code, va, off)
        check(actual == expected, "different destination")
        item = dict(offset=off, destination=hex(actual))
        if kind == 4:
            check(r["symbol"] == symbols[actual] and code[off-1] == 0xe8, "wrong call")
        elif kind == 9:
            check(code[off-2:off] == b"\xff\x15" and image.within(actual, ".got"), "GOT call")
            check(r["symbol"].endswith("24panic_const_add_overflow") and
                  image.relative[actual] == PANIC, "overflow slot")
            item["addend"] = hex(PANIC)
        else:
            check(r["symbol"].startswith("anon.") and code[off-3:off] == b"\x48\x8d\x3d", "Location lea")
            check(image.within(actual, ".data.rel.ro") and image.relative[actual] == 0x439c31, "file pointer")
            n, line, col = struct.unpack_from("<QII", image.data, image.offset(actual) + 8)
            p = image.offset(image.relative[actual])
            check((image.data[p:p+n], line, col) == (LOC.encode(), 78, 9), "Location literal")
            item.update(file=LOC, line=line, column=col, path_va="0x439c31")
        result.append(item)
    return result


def compare(compiled, bodies, tgt, image):
    rows = compiled["records"]
    check([r["start"] for r in rows] == list(EDGES) and len(bodies) == sum(SIZES.values()), "function set")
    symbols = {r["start"]: r["function"] for r in rows}
    check(symbols[START] == "count_rows" and "5LimbsyEN" in symbols[WORDS]
          and "18varint_u64_ordered" in symbols[LENGTH], "function roles")
    check(rows[0]["relocations"][-2:] and [r["symbol"] for r in rows[0]["relocations"][-2:]]
          == [r["symbol"] for r in rows[2]["relocations"]], "shared probe panic operands")
    for row in rows:
        va, n, pos = row["start"], row["bytes"], row["source_offset"]
        f = row["unwind"]
        check(tgt.table[va] == tgt.fdes[va]["fde"], "unwind header")
        actual = UNWIND["target_record"](tgt, va)
        check(row["end"] == va + n and n == SIZES[va] == f["fde_range"] == actual["range"], "FDE extent")
        check(f["aug"] == actual["aug"] == "zR" and f["lsda"] is None and
              bytes.fromhex(f["cie"]) == actual["cie"] and
              UNWIND["linked_program"](f) == actual["program"], "unwind program")
        code, source = tgt.body(va, n), bodies[pos:pos+n]
        check(bp.digest(source) == row["source_body_sha256"], "compiled digest")
        rel = row["relocations"]
        row["bindings"] = bindings(image, va, code, rel, symbols)
        check(all(source[r["offset"]:r["offset"]+4] == bytes(4) for r in rel), "unplaced fields")
        row["comparison"] = bp.compare(source, code, rel)
        check(row["comparison"]["relocation_qualified"], "non-relocation difference")
        row["target_body_sha256"] = bp.digest(code)
    control = bytes.fromhex(compiled["negative_control"])
    neg = bp.compare(control, tgt.body(START, 536), rows[0]["relocations"])
    check(not neg["relocation_qualified"], "iterator control unexpectedly matched")
    compiled["negative_differences"] = neg["non_relocation_difference_offsets"]
    panic = tgt.body(PANIC, 25)
    alt = bytes.fromhex(compiled["panic_code"])
    check(tgt.fdes[PANIC]["range"] == len(alt) == 25 and
          alt[:10] + alt[14:21] == panic[:10] + panic[14:21], "panic helper")
    literal, slot = dest(panic, PANIC, 10), dest(panic, PANIC, 21)
    p = image.offset(literal)
    check(literal == 0x46eadd and image.data[p:p+28] == MESSAGE and
          slot == 0x64df6b8 and image.relative[slot] == FORMAT, "panic data or panic_fmt")
    compiled["panic"] = dict(start=hex(PANIC), literal=hex(literal), message=MESSAGE.decode(),
                             got=hex(slot), panic_fmt=hex(FORMAT))
    return compiled


def census(tgt, image, windows):
    """Mapped lower slice only. A registration is not an identity decision."""
    registered = {w["start"]: w for w in windows
                  if w["target"] == "node115" and w["component"] == "serialization" and w["start"] < 0x4000000}
    with (MAP / "inventory.tsv").open() as stream:
        mapped = {int(r["start_va"], 16): int(r["end_va"], 16)
                  for r in csv.DictReader(stream, delimiter="\t")
                  if r["scope"] == "serialization" and int(r["start_va"], 16) < 0x4000000}
    inventory = []
    for va, end in sorted(mapped.items()):
        check(end == va + tgt.fdes[va]["range"] and tgt.table[va] == tgt.fdes[va]["fde"], "mapped FDE")
        w = registered.get(va)
        if w:
            check(w["end"] == end and w["target_body_sha256"] == bp.digest(tgt.body(va, end-va)), "registry extent")
        inventory.append(dict(start=hex(va), end=hex(end), window=w["id"] if w else None))
    tables = MAPPED["read_data_tables"](image)
    MAPPED["check_data_tables"](tables, image)
    members = {a for a in mapped if 0x1607c70 <= a < 0x1609aaa}
    slots = {hex(slot): hex(va) for slot, va in sorted(image.relative.items())
             if va in members and image.within(slot, ".data.rel.ro")}
    return dict(total_function_windows=len(mapped), mapped_bytes=sum(b-a for a, b in mapped.items()),
                registered=len(registered.keys() & mapped.keys()),
                registered_bytes=sum(b-a for a, b in mapped.items() if a in registered),
                unregistered=[hex(a) for a in mapped if a not in registered],
                dedicated_cgu_data_references=slots, data_tables=tables, inventory=inventory)


def window(row):
    rel = str(HERE.relative_to(ROOT))
    return dict(id=ID, target="node115", component="serialization", dependency="vendored-crates",
                label="bincode-fork VecDeque<([u8; 20], signature)> size pass with two limb calls (0x24e8860)",
                start=START, end=START+536, target_body_sha256=row["target_body_sha256"],
                source=dict(path=rel+"/bodies.bin", encoding="binary", offset=0, length=536,
                            body_sha256=row["source_body_sha256"]),
                source_kind="independent model of vendored-crate code (bincode-fork encoder)",
                boundary_basis="Complete #115 FDE, rustc 1.95.0 ThinLTO, unlinked, three direct calls and two panic operands",
                evidence=rel+"/records.json",
                relocations=dict(path=rel+"/records.json", pointer=["records", 0, "relocations"]))


def verify(saved, bodies, tgt, image, windows, rebuilt=None):
    row = saved["records"][0]
    check(saved["target_sha256"] == SHA and saved["rustc"] == RUSTC, "build identity")
    # Keep the census reproducible when later packets cover additional FDEs.
    snapshot = saved["lower_mapped_slice"]
    starts = {int(r["start"], 16) for r in snapshot["inventory"] if r["window"]}
    selected = [w for w in windows if w["start"] in starts]
    check(snapshot == census(tgt, image, selected), "lower inventory")
    check(any(w == window(row) for w in selected), "shard")
    if rebuilt is not None:
        compiled, live = rebuilt
        check(live == bodies, "recompiled sections")
        compiled = compare(compiled, live, tgt, image)
        check(all(saved[k] == v for k, v in compiled.items()), "recompiled metadata")
    else:
        replay = compare(json.loads(json.dumps(saved, sort_keys=True)), bodies, tgt, image)
        check(saved == replay, "static comparison")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--rebuild", action="store_true")
    parser.add_argument("--live", action="store_true", help="also print the current lower mapped census")
    opts = parser.parse_args()
    saved = json.loads(RECORDS.read_text())
    tgt, image = target()
    windows = bp.load_registry(ROOT)["windows"]
    verify(saved, BODIES.read_bytes(), tgt, image, windows, build() if opts.rebuild else None)
    print(RUSTC, "ThinLTO", SHA)
    for row in saved["records"]:
        m = row["comparison"]
        print(hex(row["start"]), m["bytes"], "bytes, raw equal", m["raw_equal_bytes"],
              "non-relocation equal", m["equal_non_relocation_bytes"], "CIE and CFA verified")
        for edge in row["bindings"]:
            print("  ", edge)
    print("Panic boundary", saved["panic"])
    print("Rejected same-size iterator control at offsets", saved["negative_differences"])
    for label, stats in [("snapshot", saved["lower_mapped_slice"])] + (
            [("current", census(tgt, image, windows))] if opts.live else []):
        print(label, {k: v for k, v in stats.items() if k not in
                      ("inventory", "data_tables", "dedicated_cgu_data_references")})
    print("One unplaced relocation-qualified window. No helper, raw or gate credit.")


if __name__ == "__main__":
    main()
