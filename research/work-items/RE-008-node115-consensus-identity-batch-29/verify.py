"""RE-008 #3926. Rebuild 9 consensus drop/Arc/bounded-Debug FDEs and compare whole #115 FDEs."""
import json
from pathlib import Path
import re
import shutil
import struct
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "RE-008-node115-consensus-signing-bindings"))
from verify import Object, Target, SHA, ROOT, compare, check, sha

PC32, PLT32, GOTPCREL = 2, 4, 9
SDALLOCX, CLEANUP_SLOT, FMT_WRITE, FIELD_A_DROP = 0x64df4a0, 0x64df4c0, 0x64df6f0, 0x64e1088
SLOTS = {
    SDALLOCX: 0x635de30,
    CLEANUP_SLOT: 0x1680cab,
    FMT_WRITE: 0x1680500,
    FIELD_A_DROP: 0x15516f0,
}
RODATA = {
    0x43b857: b"\xc0\x00",
    0x9365e2: b"[...]",
}
VTABLE_VA = 0x64b0ec0
VTABLE_HEADER = (0, 16, 8)  # (drop_in_place=null, size=16, align=8)

FLAGS = [
    "rustc", "+1.95.0", "--edition=2021", "-Copt-level=3", "-Cdebuginfo=0",
    "-Cpanic=unwind", "-Ctarget-cpu=x86-64-v3", "-Ctarget-feature=-avx,-avx2",
    "-Cforce-frame-pointers=no", "-Cembed-bitcode=yes", "-Ldependency=out", "--out-dir=out",
]
BUILDS = {
    "out": [
        FLAGS + ["-Ccodegen-units=1", "--crate-type=rlib", "--crate-name=extcrate", "extcrate.rs"],
        FLAGS + ["-Ccodegen-units=5", "--crate-type=rlib", "--crate-name=node", "node.rs"],
        FLAGS + [
            "-Ccodegen-units=4", "-Clto=thin", "--crate-type=bin", "--crate-name=main",
            "-Csave-temps", "--extern=extcrate=out/libextcrate.rlib", "--extern=node=out/libnode.rlib",
            "-Clink-arg=-Wl,--unresolved-symbols=ignore-all", "main.rs",
        ],
    ],
}

FREE = ("_rjem_sdallocx", GOTPCREL, SDALLOCX)
CLEANUP = ("panic_in_cleanup", GOTPCREL, CLEANUP_SLOT)
RESUME = ("_Unwind_Resume", PLT32, 0x63f0a50)
WRITE = ("core3fmt5write", GOTPCREL, FMT_WRITE)
DATA_FMT = ("anon.", PC32, 0x43b857)
DATA_ELLIPSIS = ("anon.", PC32, 0x9365e2)
VTABLE = ("anon.", PC32, VTABLE_VA)

# (build, role, symbol_pattern, first_reloc_hint_or_None, #115 start, size, edges)
FUNCTIONS = [
    ("out", "Arc<()>::drop_slow (consensus unit-payload release)", r"Arc\$LT\$T\$C\$A\$GT\$9drop_slow", None,
     0x5a8d2d0, 30, [FREE]),
    ("out", "Arc<String + [u64; 2]>::drop_slow (consensus named payload release)", r"Arc\$LT\$T\$C\$A\$GT\$9drop_slow", None,
     0x5a8ddb0, 57, [FREE, FREE]),
    ("out", "Arc<#[repr(align(128))] DropInner>::drop_slow (consensus 128B-aligned inner release)", r"Arc\$LT\$T\$C\$A\$GT\$9drop_slow", None,
     0x5a8d420, 109, [("DropInner", PLT32, 0x5a42870), FREE, FREE, RESUME]),
    ("out", "Arc<TwoFieldDrop>::drop_slow (consensus two-field inner release)", r"Arc\$LT\$T\$C\$A\$GT\$9drop_slow", None,
     0x5a8b480, 130, [("FieldA", GOTPCREL, FIELD_A_DROP), ("FieldB", PLT32, 0x5a39fb0), FREE,
                      ("FieldB", PLT32, 0x5a39fb0), FREE, RESUME, CLEANUP]),
    ("out", "Arc<Vec<Elem168> + [u64; 4]>::drop_slow (consensus vector-element drop)", r"Arc\$LT\$T\$C\$A\$GT\$9drop_slow", None,
     0x5a8d060, 240, [("DropBody158", PLT32, 0x5b1d0f0), FREE, FREE, ("DropBody158", PLT32, 0x5b1d0f0),
                      FREE, FREE, RESUME, CLEANUP]),
    ("out", "Bounded 10,000-byte Debug wrapper (consensus type 1, 0x5941440)", r"TruncDbg\$LT\$T\$GT\$.*3fmt", "InnerDbg1",
     0x582a020, 120, [("InnerDbg1", PC32, 0x5941440), VTABLE, DATA_FMT, WRITE, DATA_ELLIPSIS]),
    ("out", "Bounded 10,000-byte Debug wrapper (consensus type 2, 0x5a2e340)", r"TruncDbg\$LT\$T\$GT\$.*3fmt", "InnerDbg2",
     0x582a0a0, 120, [("InnerDbg2", PC32, 0x5a2e340), VTABLE, DATA_FMT, WRITE, DATA_ELLIPSIS]),
    ("out", "drop_in_place<String + Option<TaskHandle>> (consensus task handle drop)", r"^keep_drop_41$", None,
     0x5a41b00, 41, [FREE]),
    ("out", "drop_in_place<ResetPart + Box<dyn Trait>> (consensus 3-variant boxed trait drop)", r"4node8drop_188", None,
     0x5a473c0, 188, [FREE, FREE, RESUME]),
]


def build(edit=None):
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as tmp:
        tmp = Path(tmp)
        for src in (HERE / "source").iterdir():
            if edit and src.name == edit[0]:
                text = src.read_text(encoding="utf-8")
                check(text.count(edit[1]) == 1, f"control edit match in {src.name}")
                (tmp / src.name).write_text(text.replace(edit[1], edit[2]), encoding="utf-8")
            else:
                shutil.copy(src, tmp / src.name)
        results = {}
        for name, commands in BUILDS.items():
            (tmp / name).mkdir()
            for cmd in commands:
                subprocess.run(cmd, check=True, cwd=tmp, stderr=subprocess.DEVNULL)
            results[name] = [p.read_bytes() for p in sorted((tmp / name).glob("main.*.rcgu.o"))]
        return results


def find_symbol(objects, pattern, size, first_hint):
    matches = []
    for obj in objects:
        for name, kind, index, value, found in obj.syms:
            if kind == 2 and index and value == 0 and found == size and re.search(pattern, name):
                if first_hint is not None:
                    rels = list(obj.relocs(index))
                    if not rels or first_hint not in rels[0][3]:
                        continue
                matches.append((obj, name, index))
    check(len(matches) == 1, (pattern, size, first_hint, len(matches)))
    return matches[0]


def analyze(target, objects, role, pattern, first_hint, start, size, edges):
    actual = target.body(start)
    check(len(actual) == size, (hex(start), "whole FDE", len(actual), size))
    obj, symbol, index = find_symbol(objects, pattern, size, first_hint)
    body = obj.body(index)
    linked = bytearray(body)
    fields, sites = [], []
    rels = list(obj.relocs(index))
    for (want, kind, dest), (off, typ, add, sym, sec, at) in zip(edges, rels, strict=True):
        check(typ == kind and add == -4 and body[off:off+4] == bytes(4) and want in sym,
              (hex(start), "RELA field", want, sym, typ, kind))
        if dest in RODATA:
            expected = RODATA[dest]
            check(target.read(".rodata", dest, len(expected)) == expected
                  and obj.body(sec)[at:at+len(expected)] == expected, f"rodata {dest:#x}")
        struct.pack_into("<i", linked, off, dest + add - start - off)
        fields.append(dict(offset=off, type=typ, addend=add, width=4))
        sites.append(dict(role=want, destination=dest))
    result = compare(body, actual, fields)
    check(result["relocation_qualified"] and linked == actual, (hex(start), "prediction"))
    masked = {i for f in fields for i in range(f["offset"], f["offset"] + 4)}
    for pos in range(size):
        changed = bytearray(actual)
        changed[pos] ^= 1
        accepted = compare(body, changed, fields)["relocation_qualified"]
        check(accepted == (pos in masked) and changed != linked, (hex(start), pos, "corruption control"))
    return dict(
        start=start,
        end=start + size,
        role=role,
        symbol=re.sub("17h[0-9a-f]{16}E$", "", symbol),
        source_body_sha256=sha(body),
        target_body_sha256=sha(actual),
        prediction_sha256=sha(linked),
        comparison=result,
        relocations=fields,
        sites=sites,
    ), body


def facts(target):
    for slot, dest in SLOTS.items():
        check(target.relative[slot] == dest, f"slot {slot:#x}")
    for va, want in RODATA.items():
        check(target.read(".rodata", va, len(want)) == want, f"rodata {va:#x}")
    hdr = struct.unpack("<3Q", target.read(".data.rel.ro", VTABLE_VA, 24))
    check(hdr == VTABLE_HEADER, f"vtable {VTABLE_VA:#x} header {hdr}")
    inv_path = HERE.parent / "RE-008-node115-consensus-mapped-inventory/inventory.tsv"
    inv_starts = {int(line.split("	")[0], 16) for line in inv_path.read_text(encoding="utf-8").splitlines()[1:] if line.strip()}
    check(inv_starts.issuperset(row[4] for row in FUNCTIONS), "mapped inventory membership")
    return dict(
        got={hex(k): hex(v) for k, v in SLOTS.items()},
        rodata={hex(k): v.hex() for k, v in RODATA.items()},
        vtable={hex(VTABLE_VA): list(VTABLE_HEADER)},
    )


def rebuild(target, edit=None):
    objects = {name: [Object(blob) for blob in files] for name, files in build(edit=edit).items()}
    records, code = [], b""
    for name, *unit in FUNCTIONS:
        record, body = analyze(target, objects[name], *unit)
        records.append(record | {"source_offset": len(code), "build": name})
        code += body
    return records, code


def control(target):
    edit = ("main.rs", "remaining: 10_000", "remaining: 9_999")
    objects = {name: [Object(blob) for blob in files] for name, files in build(edit=edit).items()}
    obj, _, idx = find_symbol(objects["out"], FUNCTIONS[5][2], FUNCTIONS[5][5], FUNCTIONS[5][3])
    mutated = obj.body(idx)
    actual = target.read(".text", FUNCTIONS[5][4], FUNCTIONS[5][5])
    rels = [dict(offset=o, type=t, addend=a, width=4) for o, t, a, _, _, _ in obj.relocs(idx)]
    res = compare(mutated, actual, rels)
    check(not res["relocation_qualified"], "source mutation control must fail")
    return dict(edit=list(edit), mutated_comparison=res)


def main():
    (ROOT / "work").mkdir(exist_ok=True)
    target = Target()
    known = facts(target)
    records, code = rebuild(target)
    check((records, code) == rebuild(target), "two fresh builds")
    ctrl = control(target)
    result = dict(
        target_sha256=SHA,
        builds=BUILDS,
        source_sha256={p.name: sha(p.read_bytes()) for p in sorted((HERE / "source").iterdir())},
        **known,
        control=ctrl,
        records=records,
    )
    for name, text in (("records.json", json.dumps(result, indent=1)), ("rebuilt.hex", code.hex())):
        if sys.argv[1:] == ["--write"]:
            (HERE / name).write_text(text + "\n", encoding="utf-8")
        check((HERE / name).read_text(encoding="utf-8") == text + "\n", name)
    for r in records:
        c = r["comparison"]
        print(hex(r["start"]), r["role"], c["bytes"], "bytes,", c["raw_equal_bytes"], "raw,",
              len(r["relocations"]), "edges")
    total = sum(r["end"] - r["start"] for r in records)
    print(f"PASS #115 consensus identity batch-29, {len(records)} FDEs, {total} bytes, "
          f"{total} corruption controls, two fresh builds, source control differs")


if __name__ == "__main__":
    main()
