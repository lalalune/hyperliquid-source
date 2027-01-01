"""RE-008 #3926. Rebuild the consensus counter record FDE 0x57e7100 (format the counter name, look up or insert its map entry, update it) and compare the whole #115 FDE."""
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

PLT32, PC32, GOTPCREL = 4, 2, 9
FMT_SLOT, FORMAT_SLOT, RECORD_SLOT, SDALLOCX_SLOT = 0x64ebce8, 0x64df6e8, 0x64e0f68, 0x64df4a0
SLOTS = {
    FMT_SLOT: 0x582ad40,
    FORMAT_SLOT: 0x141e3a0,
    RECORD_SLOT: 0x1545900,
    SDALLOCX_SLOT: 0x635de30,
}
START, SIZE = 0x57e7100, 173
CALLER_SLOT = 0x64e5b78
CALLERS = (0x2424190, 0x2e16d28, 0x2e16d4a, 0x2e16d67, 0x2e18ad6, 0x2e19b94, 0x2e20927)
TEMPLATE_VA, TEMPLATE = 0x432ed3, b"\x0aconsensus/\xc0\x00"

FLAGS = [
    "rustc", "+1.95.0", "--edition=2021", "-Copt-level=3", "-Coverflow-checks=yes",
    "-Cembed-bitcode=yes", "--out-dir=out", "-Ccodegen-units=4",
]
BUILDS = {
    "out": [
        FLAGS + ["--crate-type=rlib", "--crate-name=cc", "cc.rs"],
        FLAGS + [
            "-Clto=thin", "--crate-type=bin", "--crate-name=main", "-Csave-temps", "-Lout",
            "--extern", "cc=out/libcc.rlib", "-Clink-arg=-Wl,--unresolved-symbols=ignore-all", "main.rs",
        ],
    ],
}

FMT = ("cc..Counter$u20$as$u20$core..fmt..Display", GOTPCREL, FMT_SLOT)
TPL = (".Lanon.", PC32, TEMPLATE_VA)
FORMAT = ("format_inner", GOTPCREL, FORMAT_SLOT)
ENTRY = ("fnd3Map5entry", PLT32, 0x4dc29d0)
INSERT = ("fnd5Entry14or_insert_with", PLT32, 0x4da4020)
RECORD = ("hist_record", GOTPCREL, RECORD_SLOT)
FREE = ("_rjem_sdallocx", GOTPCREL, SDALLOCX_SLOT)
RESUME = ("_Unwind_Resume", PLT32, 0x63f0a50)

ROLE = ("consensus counter record: name = format!(\"consensus/{counter}\"); "
        "map.entry(counter).or_insert_with(|| new(&name)) then a cross-crate update(value, x); drop name")
FUNCTIONS = [
    ("out", ROLE, r"^_ZN4main4cons8Counters6record", START, SIZE,
     [FMT, TPL, FORMAT, ENTRY, INSERT, RECORD, FREE, FREE, RESUME]),
]


def imported(target, slot):
    table, dynsym, names = (target.sections[n] for n in (".rela.dyn", ".dynsym", ".dynstr"))
    symbol, = [info >> 32 for va, info, _ in struct.iter_unpack(
        "<QQq", target.image[table["offset"]:table["offset"] + table["size"]])
        if va == slot and info & 0xffffffff == 6]
    at = names["offset"] + struct.unpack_from("<I", target.image, dynsym["offset"] + 24 * symbol)[0]
    return target.image[at:target.image.index(b"\0", at)].decode()


def build(edit=None):
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as tmp:
        tmp = Path(tmp)
        for src in sorted((HERE / "source").iterdir()):
            if edit and src.name == edit[0]:
                text = src.read_text()
                check(text.count(edit[1]) == 1, f"control edit match in {src.name}")
                (tmp / src.name).write_text(text.replace(edit[1], edit[2]))
            else:
                shutil.copy(src, tmp / src.name)
        results = {}
        for name, commands in BUILDS.items():
            (tmp / name).mkdir()
            for cmd in commands:
                subprocess.run(cmd, check=True, cwd=tmp, stderr=subprocess.DEVNULL)
            results[name] = [p.read_bytes() for p in sorted((tmp / name).glob("main.*.rcgu.o"))]
        return results


def find_symbol(objects, pattern, size):
    matches = []
    for obj in objects:
        for name, kind, index, value, found in obj.syms:
            if kind == 2 and index and value == 0 and found == size and re.search(pattern, name):
                matches.append((obj, name, index))
    check(len(matches) == 1, (pattern, size, len(matches)))
    return matches[0]


def analyze(target, objects, role, pattern, start, size, edges):
    actual = target.body(start)
    check(len(actual) == size, (hex(start), "whole FDE", len(actual), size))
    obj, symbol, index = find_symbol(objects, pattern, size)
    body = obj.body(index)
    linked = bytearray(body)
    fields, sites = [], []
    try:
        rels = list(obj.relocs(index))
    except KeyError:
        rels = []
    for (want, kind, dest), (off, typ, add, sym, *_) in zip(edges, rels, strict=True):
        check(typ == kind and add == -4 and body[off:off+4] == bytes(4) and want in sym,
              (hex(start), "RELA field", want, sym, typ, kind))
        struct.pack_into("<i", linked, off, dest + add - start - off)
        fields.append(dict(offset=off, type=typ, addend=add, width=4))
        sites.append(dict(role=want, destination=dest))
    result = compare(body, actual, fields)
    check(result["relocation_qualified"] and linked == actual, (hex(start), "prediction"))
    for (want, kind, dest), (off, typ, add, sym, ndx, val) in zip(edges, rels):
        if kind == PC32:
            data = obj.body(ndx)[val:val + len(TEMPLATE)]
            check(data == TEMPLATE == target.read(".rodata", dest, len(TEMPLATE)), (hex(start), "template bytes"))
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
    check(target.relative[CALLER_SLOT] == START, "caller slot")
    for site in CALLERS:
        call = target.read(".text", site, 6)
        check(call[:2] == b"\xff\x15" and site + 6 + struct.unpack("<i", call[2:])[0] == CALLER_SLOT, f"caller {site:#x}")
    return dict(got={hex(k): hex(v) for k, v in SLOTS.items()}, caller_slot=hex(CALLER_SLOT),
                callers_through_slot=[hex(s) for s in CALLERS])


def rebuild(target, edit=None):
    objects = {name: [Object(blob) for blob in files] for name, files in build(edit=edit).items()}
    records, code = [], b""
    for name, *unit in FUNCTIONS:
        record, body = analyze(target, objects[name], *unit)
        records.append(record | {"source_offset": len(code), "build": name})
        code += body
    return records, code


def control(target, base):
    edit = ("main.rs", "hist_new(&name)), x)", "hist_new(&name)), x ^ 1)")
    objects = {name: [Object(blob) for blob in files] for name, files in build(edit=edit).items()}
    actual = target.body(START)
    matches = [(obj.body(idx), name) for obj in objects["out"] for name, kind, idx, val, sz in obj.syms
               if kind == 2 and idx and val == 0 and re.search(FUNCTIONS[0][2], name)]
    check(len(matches) == 1 and matches[0][0] != base and
          (len(matches[0][0]) != SIZE or not compare(matches[0][0], actual,
                                                       base_fields(target))["relocation_qualified"]),
          "source mutation control must lose the window")
    return dict(edit=list(edit), mutated_size=len(matches[0][0]), target_size=len(actual))


def base_fields(target):
    return BASE_FIELDS


def main():
    (ROOT / "work").mkdir(exist_ok=True)
    target = Target()
    known = facts(target)
    records, code = rebuild(target)
    check((records, code) == rebuild(target), "two fresh builds")
    global BASE_FIELDS
    BASE_FIELDS = records[0]["relocations"]
    ctrl = control(target, code)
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
            (HERE / name).write_text(text + "\n")
        check((HERE / name).read_text() == text + "\n", name)
    for r in records:
        c = r["comparison"]
        print(hex(r["start"]), r["role"], c["bytes"], "bytes,", c["raw_equal_bytes"], "raw,",
              len(r["relocations"]), "edges")
    total = sum(r["end"] - r["start"] for r in records)
    print(f"PASS #115 consensus counter record 0x57e7100, {len(records)} FDEs, {total} bytes, "
          f"{total} corruption controls, two fresh builds, source control differs")


if __name__ == "__main__":
    main()
