"""RE-010 #3912. Compare the three #115 UserOutcome executors with compiled Rust."""
import importlib.util
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
spec = importlib.util.spec_from_file_location(
    "admission", HERE.parent / "RE-010-node115-dispatch-admission/verify.py")
ad = importlib.util.module_from_spec(spec)
spec.loader.exec_module(ad)
require = ad.require
RUST = ["rustc", "+1.95.0", "--edition=2021", "-Copt-level=3", "-Coverflow-checks=yes",
        "-Ccodegen-units=16", "--crate-type=lib", "--emit=obj", "outcome.rs"]
SIZE = 2541
PC32, PLT32, GOT, RELATIVE, GLOB_DAT = 2, 4, 9, 8, 6
# Each operand: offset, kind, object symbol, key into the copy's addresses.
OPERANDS = [
    (0x9a, PLT32, "11search_tree17h", "tree"), (0xcf, PLT32, "16binary_search_by17h", "deque"),
    (0x13e, PC32, ".rodata.handler", "table"), (0x15c, GOT, "outcome", "outcome"),
    (0x190, PC32, ".data.rel.ro.", "quote_at"), (0x19e, GOT, "quote", "quote"),
    (0x1b8, GOT, "token", "token"), (0x215, GOT, "parse", "parse"),
    (0x263, GOT, "scale", "scale"), (0x37f, PC32, ".rodata.handler", "table"),
    (0x3ab, GOT, "outcome", "outcome"), (0x3ef, GOT, "question", "question"),
    (0x43d, GOT, "question", "question"), (0x46c, GOT, "outcome", "outcome"),
    (0x4ce, GOT, "negate", "negate"), (0x534, GOT, "negate_plan", "negate_plan"),
    (0x613, GOT, "merge_question", "merge_question"),
    (0x69a, GOT, "merge_question_plan", "merge_question_plan"),
    (0x73a, GOT, "merge", "merge"), (0x7c1, GOT, "merge_plan", "merge_plan"),
    (0x81b, GOT, "memcpy", "memcpy"), (0x835, PLT32, "6ledger5apply17h", "apply"),
    (0x878, PLT32, "6ledger6finish17h", "finish"), (0x940, PC32, ".data.rel.ro.", "split_at"),
    (0x96f, PLT32, "6ledger5split17h", "split"),
]
COPIES = json.loads((HERE / "bindings.json").read_text())


def build():
    found = {}
    for layout, extra in [("base", []), ("wide", ["--cfg=wide"])]:
        with tempfile.TemporaryDirectory(dir=ROOT / "work") as tmp:
            subprocess.run(RUST + extra + ["--out-dir", tmp], cwd=HERE, check=True)
            for path in sorted(Path(tmp).glob("*.o")):
                obj = path.read_bytes()
                for names, body, fields in ad.object_functions(obj):
                    if "handler" in names:
                        require(layout not in found, "duplicate handler")
                        rel = ad.symbols(obj, "handler")
                        require(fields == [r[:3] for r in rel], "RELA section")
                        named = {s["name"]: ad.part(obj, s) for s in ad.sections(obj)}
                        table = list(struct.iter_unpack("<QQq", named[".rela.rodata.handler"]))
                        syms = list(struct.iter_unpack("<IBBHQQ", named[".symtab"]))
                        for _, info, _ in table:
                            sym = syms[info >> 32]
                            require(sym[4] == 0 and ad.sections(obj)[sym[3]]["name"] == ".text.handler",
                                    "table base")
                        require(named[".rodata.handler"] == bytes(16) and
                                [(o, i & 0xffffffff) for o, i, _ in table] ==
                                [(0, PC32), (4, PC32), (8, PC32), (12, PC32)], "table RELA")
                        found[layout] = (body, rel, [a - o for o, _, a in table], ad.digest(obj))
    require(set(found) == {"base", "wide"}, "handlers")
    return found


def place(body, va, rel):
    out = bytearray(body)
    for r in rel:
        off = r["offset"]
        require(out[off:off+4] == bytes(4), "object displacement")
        struct.pack_into("<i", out, off, r["destination"] + r["addend"] - va - off)
    return bytes(out)


def location(im, rel, va):
    """core::panic::Location {&str, u32, u32}; the pointer is a RELATIVE reloc."""
    size, line, col = struct.unpack("<QII", ad.read(im, va + 8, 16))
    kind, ptr, _ = rel[va]
    require(kind == RELATIVE, "location pointer")
    return dict(file=ad.read(im, ptr, size).decode(), line=line, column=col)


def check(im, rel, va, copy, built):
    body, fields, arms, obj_hash = built
    _, end = im.exact_fde(va)
    target = ad.read(im, va, end - va)
    require(end - va == len(body) == SIZE, "extent")
    require(len(fields) == len(OPERANDS), "operand coverage")
    rows = []
    for (off, kind, addend, name), want in zip(fields, OPERANDS):
        require((off, kind, addend) == (*want[:2], -4), f"operand {off:#x}")
        require(name == want[2] if kind == GOT else want[2] in name, f"symbol {name}")
        dest = int(copy[want[3]]["slot" if kind == GOT else "address"], 16)
        row = dict(offset=off, width=4, kind=kind, addend=addend, symbol=name, destination=dest)
        if kind == GOT:
            got, callee, sym = rel[dest]
            if want[3] == "memcpy":
                require((got, sym) == (GLOB_DAT, "memcpy"), "memcpy slot")
            else:
                require((got, callee) == (RELATIVE, int(copy[want[3]]["address"], 16)), want[3])
                im.exact_fde(callee)
                row["got_callee"] = callee
        elif kind == PLT32:
            im.exact_fde(dest)
        rows.append(row)
    table = int(copy["table"]["address"], 16)
    native = ad.read(im, table, 16)
    placed_table = b"".join(struct.pack("<i", va + a - table) for a in arms)
    require(placed_table == native, "jump table")
    result = ad.compare(body, target, rows)
    require(result["relocation_qualified"] and place(body, va, rows) == target, "linked body")
    linked = place(body, va, rows)
    for i in range(SIZE):
        require(ad.mutate(target, i) != linked, "target mutation")
    for r in rows:
        r["destination"] += 1
        require(place(body, va, rows) != target, "shifted binding")
        r["destination"] -= 1
    for i in range(16):
        require(ad.mutate(native, i) != placed_table, "table mutation")
    return body, dict(start=va, end=end, symbol="handler", file_offset=im.offset(va),
                      target_body_sha256=ad.digest(target), source_body_sha256=ad.digest(body),
                      object_sha256=obj_hash, relocations=rows, comparison=result,
                      table=table, table_sha256=ad.digest(native), arm_offsets=arms,
                      locations={k: location(im, rel, int(copy[k]["address"], 16))
                                 for k in ("quote_at", "split_at")})


def replay():
    im = ad.load_image(expected=ad.SHA256)
    version = subprocess.check_output(RUST[:2] + ["-vV"], text=True)
    require("release: 1.95.0" in version and "LLVM version: 22.1.2" in version, "compiler")
    print(ad.SHA256)
    print(version.strip())
    strings = ad.part(im.blob, im.named[".dynstr"])
    syms = list(struct.iter_unpack("<IBBHQQ", ad.part(im.blob, im.named[".dynsym"])))
    rel = {va: (kind, addend, ad.string(strings, syms[index][0]))
           for va, kind, addend, index in im.relocations()}
    built = build()
    require(built == build(), "repeat build")
    records, rebuilt = [], bytearray()
    for start, copy in COPIES.items():
        body, row = check(im, rel, int(start, 16), copy["operands"], built[copy["layout"]])
        row.update(layout=copy["layout"], source_offset=len(rebuilt))
        rebuilt.extend(body)
        records.append(row)
        c = row["comparison"]
        print(f"{start}..{row['end']:#x} {copy['layout']} raw {c['raw_equal_bytes']}/{SIZE}, "
              f"outside RELA {c['equal_non_relocation_bytes']}/{c['non_relocation_bytes']}, "
              f"25 operands and 4 table entries placed, all {SIZE} bytes equal")
        print(" ", row["locations"])
    print("Two identical builds. Each copy rejected", SIZE,
          "byte changes, 25 shifted bindings and 16 table changes")
    data = dict(target_sha256=ad.SHA256, rust=RUST, wide_flag="--cfg=wide",
                compiler=version, records=records)
    for name, value in [("records.json", json.dumps(data, indent=2) + "\n"),
                        ("rebuilt.hex", rebuilt.hex() + "\n")]:
        if sys.argv[1:] == ["--write"]:
            (HERE / name).write_text(value)
        require((HERE / name).read_text() == value, "stale " + name)
        print(name, ad.digest(value.encode()))


if __name__ == "__main__":
    replay()
