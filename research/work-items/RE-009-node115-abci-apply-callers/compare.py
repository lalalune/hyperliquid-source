"""RE-009 #3923. Verify complete #115 apply-flag callers and their unwind records."""
from __future__ import annotations

import argparse
import hashlib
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
import unwind_compare_115 as U
from byte_progress import compare, require

PIN = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
COMMIT = "59807616e1fa2540724bfbac14d7976d7e4a3860"
SHARD = ROOT / "research/byte-windows/abci-apply-callers.json"
PACKET = str(HERE.relative_to(ROOT))
CALLERS = {
    0x2774590: (0x2D23610, 0x2D2561C, 0x2778AA0),
    0x56185E0: (0x5A04E40, 0x5A065F8, 0x5624C10),
    0x56186C0: (0x5A06600, 0x5A07EB6, 0x5624C10),
}
# offset: (ELF relocation kind, addend, expected part of the rustc symbol)
FIELDS = {
    15: (22, -4, "4FLAG"),
    38: (2, 20, "9ARGUMENTS"),
    81: (4, -4, "7execute"),
    91: (4, -4, "4FLAG"),
    117: (2, -4, "9ARGUMENTS"),
    139: (2, 20, "9ARGUMENTS"),
    146: (2, -4, "anon."),
    153: (2, -4, "anon."),
    169: (9, -4, "4Once4call"),
    188: (4, -4, "13drop_in_place"),
    196: (9, -4, "16panic_in_cleanup"),
    209: (4, -4, "4FLAG"),
    220: (4, -4, "_Unwind_Resume"),
}
PSABI = "gottpoff-ie-le"
RUST = ["rustc", "+1.95.0", "--edition=2024"]


def sha(data):
    return hashlib.sha256(data).hexdigest()


def build(dest):
    version = subprocess.check_output(["rustc", "+1.95.0", "-vV"], text=True)
    require(f"commit-hash: {COMMIT}" in version and "host: x86_64-unknown-linux-gnu" in version,
            "rustc 1.95.0 x86-64 Linux required")
    sysroot = subprocess.check_output(["rustc", "+1.95.0", "--print", "sysroot"], text=True).strip()
    remap = f"--remap-path-prefix={sysroot}/lib/rustlib/src/rust=/rustc/{COMMIT}"
    subprocess.run([*RUST, "-O", "--crate-name=caller", "-Ccodegen-units=16",
                    "-Coverflow-checks=yes", "--crate-type=cdylib", "-Ztls-model=initial-exec",
                    "-Clto=thin", "-Crelocation-model=pic", "-Csave-temps", "--out-dir", dest,
                    remap, f"{PACKET}/caller.rs"],
                   env=dict(os.environ, RUSTC_BOOTSTRAP="caller"), cwd=ROOT, check=True)
    return [U.Object(p.read_bytes()) for p in sorted(dest.glob("caller.caller.*.rcgu.o"))]


def function(objects, symbol):
    (obj, sec, at, size), = [
        (o, i, pos, length) for o in objects for names, i, pos, length in o.functions()
        if symbol in names
    ]
    require(at == 0 and len(obj.section(sec)) == size, f"incomplete section {symbol}")
    return obj, sec


def resolve(objects, obj, j):
    """Follow a local section or the definition in another codegen unit."""
    name, _, sec, value, _ = obj.syms[j]
    if sec:
        return obj, sec, value
    key = obj.text(name)
    (owner, section, offset), = [
        (o, i, v) for o in objects for n, _, i, v, _ in o.syms if i and o.text(n) == key
    ]
    return owner, section, offset


def operands(obj, sec):
    rels = obj.relocations(sec)
    require(set(rels) == set(FIELDS), "unexpected relocation set")
    rows = []
    for off, (kind, add, key) in FIELDS.items():
        k, sym, a = rels[off]
        name = obj.symbol(sym)
        require((k, a) == (kind, add) and key in name, f"bad {off:#x} reference {name}")
        row = dict(offset=off, width=4, kind=kind, addend=add, symbol=name)
        if kind == 22:
            _, ty, i, start, size = obj.syms[sym]
            require((ty, start, size) == (6, 0, 1) and obj.section_name(i).startswith(".tbss."),
                    "expected one-byte TLS cell")
            row["relaxation"] = PSABI
        if off in (91, 209):
            require("9call_once" in name, "wrong LocalKey thunk")
        if off == 188:
            require("5Input" in name, "drop glue for wrong owner")
        rows.append(row)
    for group in ((38, 117, 139), (91, 209)):
        require(len({rels[off][1] for off in group}) == 1, "inconsistent binding")
    return rows


def destination(text, va, off):
    displacement = struct.unpack_from("<i", text, off)[0]
    return displacement if off in (12, 15) else va + off + 4 + displacement


def unwind(frame):
    return {k: v.hex() if isinstance(v, bytes) else v for k, v in frame.items()}


def expected_operands(va):
    app, _, drop = CALLERS[va]
    return {15: -0x638, 38: 0x64F01D8, 81: app, 91: 0x150BFF0, 117: 0x64F01C0,
            139: 0x64F01D8, 146: 0x63FE250, 153: 0x63FE278, 169: 0x64DF9F0,
            188: drop, 196: 0x64DF4C0, 209: 0x150BFF0, 220: 0x63F0A50}


def match(source, target, va, fields):
    result = compare(source, target, fields)
    require(result["relocation_qualified"], "instruction differs")
    for off, expected in expected_operands(va).items():
        require(destination(target, va, off) == expected, f"destination at {va + off:#x}")
    return result


def bytes_at(image, section, va, size):
    at = image._offset(section, va)
    require(image._offset(section, va + size - 1) == at + size - 1, "bad range")
    return image.data[at:at + size]


def plt(image):
    stub = bytes_at(image, ".plt", 0x63F0A50, 16)
    require(stub[:2] == b"\xff\x25" and destination(stub, 0x63F0A50, 2) == 0x64EE178,
            "unwind PLT jump")
    names = [name for name, _, _ in image._symtab(".dynsym", ".dynstr")]
    table = image.secs[".rela.plt"]
    data = image.data[table["offset"]:table["offset"] + table["size"]]
    (info, add), = [(info, add) for a, info, add in struct.iter_unpack("<QQq", data)
                    if a == 0x64EE178]
    require((info & 0xFFFFFFFF, names[info >> 32], add) == (7, "_Unwind_Resume", 0),
            "unwind jump slot")
    return dict(stub=stub.hex(), slot=0x64EE178, symbol="_Unwind_Resume")


def check_data(image, objects, obj, sec):
    """Bind the LazyLock, its two table functions and both Once Locations."""
    records = []
    for off, va, size, slots in (
        (117, 0x64F01C0, 32, {0: 0x1568DE0}),
        (146, 0x63FE250, 40, {24: 0x1568980, 32: 0x155FD80}),
        (153, 0x63FE278, 24, {0: 0x44E31F}),
    ):
        _, j, _ = obj.relocations(sec)[off]
        owner, idx, start = resolve(objects, obj, j)
        region = ".data" if off == 117 else ".data.rel.ro"
        require(start == 0 and owner.section_name(idx).startswith(region + "."), "data region")
        body = owner.section(idx)
        require(body == bytes_at(image, region, va, size), "raw data section differs")
        rels = owner.relocations(idx)
        require(set(rels) == set(slots), "unexpected data relocation fields")
        item = dict(address=va, raw=body.hex(), children=[])
        for at, dest in slots.items():
            k, sym, add = rels[at]
            require((k, add) == (1, 0) and image.slots[va + at] == hex(dest), "data binding")
            inner, sub, offset = resolve(objects, owner, sym)
            target = dict(slot=va + at, destination=dest, symbol=owner.symbol(sym))
            if off == 153:
                path = f"/rustc/{COMMIT}/library/std/src/sync/once.rs".encode()
                require(inner.section(sub)[offset:offset + len(path)] ==
                        bytes_at(image, ".rodata", dest, len(path)) == path, "Once path")
                require(struct.unpack_from("<QII", body, 8) == (len(path), 219, 20), "Once location")
            else:
                require(not offset and ".text." in inner.section_name(sub), "expected callback")
                code = inner.section(sub)
                length = image.fdes[dest]["end"] - dest
                target.update(source_length=len(code), target_length=length, source_hash=sha(code),
                              target_hash=sha(image.body(dest, length)))
                if off == 117:
                    require("9ARGUMENTS" in target["symbol"], "wrong cache initializer")
                    target["comparison"] = "initializer boundary"
                else:
                    require("15call_once_force" in target["symbol"], "wrong table callback")
                    check_helper(image, inner, sub, dest, {62: 0x63FE330, 68: 0x64DF830, 74: 0x64DFFD0})
                    target["comparison"] = "qualified, unwind equal"
                    _, loc, _ = inner.relocations(sub)[62]
                    table, section, offset = resolve(objects, inner, loc)
                    require(not offset and table.section(section) ==
                            bytes_at(image, ".data.rel.ro", 0x63FE330, 24), "vtable callback location")
                    _, path, _ = table.relocations(section)[0]
                    source, section, at = resolve(objects, table, path)
                    require(source.section(section)[at:at + 76] == bytes_at(image, ".rodata", 0x44E31F, 76),
                            "callback source path")
            item["children"].append(target)
        records.append(item)
    return records


def check_helper(image, obj, sec, va, destinations):
    code = obj.section(sec)
    _, spans = obj.body(sec, 0, len(code))
    target = image.body(va, image.frame(va)["range"])
    require(U.same_code(code, spans, target) and obj.relaxed(sec, 0, code, target), "helper bytes")
    require(U.cause(obj.frame(sec, 0), image.frame(va)) == "equal", "helper unwind")
    require(set(obj.relocations(sec)) == set(destinations), "helper operands")
    for off, value in destinations.items():
        require(destination(target, va, off) == value, "helper destination")


def controls(source, target, va, fields, compiled, linked):
    for i in range(len(target)):
        damaged = bytearray(target)
        damaged[i] ^= 1
        try:
            match(source, damaged, va, fields)
        except ValueError:
            continue
        raise ValueError(f"unchecked byte {va + i:#x}")
    for key in ("cfa", "lsda", "cie"):
        for i in range(len(linked[key])):
            changed = bytearray(linked[key])
            changed[i] ^= 1
            require(U.cause(compiled, {**linked, key: bytes(changed)}) != "equal", f"unchecked {key}")
    return len(target), sum(len(linked[key]) for key in ("cfa", "lsda", "cie"))


def collect(image, objects):
    obj, sec = function(objects, "apply")
    source, spans = obj.body(sec, 0, 224)
    require(len(obj.section(sec)) == len(source) == 224, "wrapper size")
    fields = operands(obj, sec)
    compiled = obj.frame(sec, 0)
    require(compiled["sites"] == [(72, 13, 200, 0), (136, 37, 181, 0),
                                  (184, 8, 194, 1), (192, 32, 0, 0)], "cleanup sites")
    require(compiled["filters"] == {1: (-1,)}, "cleanup filter")
    key, idx = function(objects, obj.symbol(obj.relocations(sec)[91][1]))
    check_helper(image, key, idx, 0x150BFF0, {12: -0x638})
    require(key.symbol(key.relocations(idx)[12][1]) == obj.symbol(obj.relocations(sec)[15][1]),
            "entry/exit flag mismatch")
    got = {0x64DF9F0: 0x5C87D50, 0x64DF4C0: 0x1680CAB,
           0x64DF830: 0x1680C10, 0x64DFFD0: 0x5C9D1A0, 0x63FE330: 0x44E31F}
    for at, expected in got.items():
        require(image.slots[at] == hex(expected), f"slot {at:#x}")
    output = dict(target_sha256=PIN, source_sha256=sha((HERE / "caller.rs").read_bytes()),
                  source_frame=unwind(compiled), shared_data=check_data(image, objects, obj, sec),
                  slots={hex(k): hex(v) for k, v in got.items()}, resume=plt(image), records=[])
    for va, (app, end, drop) in CALLERS.items():
        target = image.body(va, 224)
        require(image.fdes[app]["end"] == end and image.fdes[drop]["end"] == drop + 192,
                "callee extents")
        linked = image.frame(va)
        require(U.cause(compiled, linked) == "equal", f"unwind drift {va:#x}")
        require(U.same_code(source, spans, target) and obj.relaxed(sec, 0, source, target),
                "unwind reader code check")
        result = match(source, target, va, fields)
        n, m = controls(source, target, va, fields, compiled, linked)
        output["records"].append(dict(
            start=va, end=va + 224, source_offset=0, source_body_sha256=sha(source),
            target_body_sha256=sha(target), relocations=fields, comparison=result,
            operands={hex(k): hex(v) for k, v in expected_operands(va).items()},
            frame=unwind(linked), code_mutants=n, unwind_mutants=m))
    return source, output


def shard(records):
    windows = []
    for index, row in enumerate(records):
        va = row["start"]
        app, _, _ = CALLERS[va]
        evidence = f"{PACKET}/records.json"
        windows.append(dict(
            id=f"node115-abci-apply-caller-{va:x}", target="node115", component="abci",
            label=f"ABCI apply flag and lazy argument-cache guard dispatching to {app:#x}",
            start=va, end=row["end"], target_body_sha256=row["target_body_sha256"],
            source=dict(path=f"{PACKET}/wrapper.bin", encoding="binary", offset=0, length=224,
                        body_sha256=row["source_body_sha256"]),
            source_kind="rustc 1.95.0 ThinLTO object, caller.rs apply",
            boundary_basis="Complete node .text FDE and equal-size STT_FUNC with matching unwind table",
            evidence=evidence, relocations=dict(path=evidence, pointer=["records", index, "relocations"])))
    return dict(schema_version=1, windows=windows)


def encoded(data):
    return (json.dumps(data, indent=1) + "\n").encode()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--write", action="store_true", help="save records and shard")
    args = parser.parse_args()
    require(U.SHA256 == PIN, "target changed")
    image = U.load_target()
    print("target", PIN, flush=True)
    (ROOT / "work").mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as path:
        work = Path(path)
        binary, records = collect(image, build(work / "a"))
        require((binary, records) == collect(image, build(work / "b")), "two builds disagree")
        print("two builds agree", sha(binary), flush=True)
        test = work / "tests"
        subprocess.run([*RUST, "--test", f"{PACKET}/caller.rs", "-o", test], cwd=ROOT, check=True)
        subprocess.run([test, "--test-threads=1"], check=True)
    for row in records["records"]:
        result = row["comparison"]
        print(hex(row["start"]), f"raw {result['raw_equal_bytes']}/224, "
              f"qualified {result['equal_non_relocation_bytes']}/{result['non_relocation_bytes']}, "
              f"destinations {len(row['relocations'])}, unwind equal, "
              f"rejected {row['code_mutants']} code and {row['unwind_mutants']} unwind changes")
    for dest, data in ((HERE / "wrapper.bin", binary), (HERE / "records.json", encoded(records)),
                       (SHARD, encoded(shard(records["records"])))):
        if args.write:
            dest.write_bytes(data)
        require(dest.read_bytes() == data, f"drift in {dest.name}")
        print(sha(data), dest.name)


if __name__ == "__main__":
    main()
