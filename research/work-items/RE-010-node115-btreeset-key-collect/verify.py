#!/usr/bin/env python3
"""Compare the dex-registry key-set collect (try_process into BTreeSet) with rebuilt Rust."""
import argparse
import importlib.util
import json
import os
from pathlib import Path
import re
import struct
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent
ITEMS = HERE.parent
HARNESS = ITEMS / "RE-010-node115-end-block-caller/harness"
SPEC = importlib.util.spec_from_file_location("btreeset_collect_unwind", ITEMS / "RE-010-node115-dispatch-unwind/verify.py")
u = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(u)
d = u.d
require = d.require
SOURCES = ("sets.rs",)
FLAGS = ("--crate-type bin --edition 2021 --emit=obj -Copt-level=3 -Coverflow-checks=yes "
         "-Ccodegen-units=16 -Clto=thin -Csave-temps --crate-name probe").split()
DATA, PLT, GOT = 2, 4, 9
RESUME, CLEANUP = ("_Unwind_Resume", PLT, "_Unwind_Resume"), ("panic_in_cleanup", GOT, (0x64df4c0, 0x1680cab))


LOC = "location"


def collect(from_iter, dying_next, drop_error):
    return [("9from_iter", PLT, from_iter), ("10dying_next", PLT, dying_next), ("drop_in_place", PLT, drop_error),
            RESUME, CLEANUP]


# start: (record name, symbol pattern, operands in order as (symbol part, relocation kind, destination))
# Each is core::iter::adapters::try_process for collect::<Result<BTreeSet<Key>, Error>>(): it calls
# BTreeSet::from_iter on the GenericShunt and, on error, drops the set through IntoIter::dying_next.
TARGETS = dict([
    (0x2784e50, ("try_process", "11try_process", collect(0x22b9fe0, 0x2444c50, 0x277e390))),
    (0x50f9920, ("try_process", "11try_process", collect(0x53497f0, 0x51e1590, 0x50f0280))),
    (0x50fb0e0, ("try_process", "11try_process", collect(0x5347b00, 0x51e1590, 0x50f0280))),
])

COPIES = dict()

# Standard-library generic, instantiated for the key and error types. Not first-party code.
DEPENDENCY = dict(try_process="rust-core")


def copy_of(start):
    """Name the build that a window comes from. The timed and recording copies lie above 0x4d00000."""
    return COPIES.get(start) or ("direct" if start < 0x4d00000 else "timed")


def compile_sources():
    work = d.ROOT / "work"
    work.mkdir(exist_ok=True)
    rows = []
    with tempfile.TemporaryDirectory(dir=work) as tmp:
        tmp = Path(tmp)
        subprocess.run(["cargo", "+1.95.0", "build", "--quiet", "--locked", "--release", "--offline", "-p", "probe"],
                       cwd=HARNESS, check=True, env=dict(os.environ, CARGO_TARGET_DIR=str(tmp / "deps")))
        deps = tmp / "deps/release/deps"
        lib, = deps.glob("libtikv_jemallocator-*.rlib")
        for source, copy in ((s, c) for s in SOURCES for c in sorted(set(map(copy_of, TARGETS)))):
            out = tmp / copy / source.removesuffix(".rs")
            out.mkdir(parents=True)
            (out / source).write_bytes((HERE / source).read_bytes())
            subprocess.run(["rustc", "+1.95.0", *FLAGS, "--cfg", copy, "-Awarnings", "-L", f"dependency={deps}",
                            "--extern", f"tikv_jemallocator={lib}", source], cwd=out, check=True)
            for path in sorted(out.glob("probe.*.rcgu.o")):
                if path.read_bytes()[:4] == b"\x7fELF":
                    rows += [dict(r, copy=copy) for r in functions(d.Object(path.read_bytes()), source)]
    return rows


def functions(obj, source):
    patterns = {pattern for _, pattern, _ in TARGETS.values()}
    rows = []
    for symbol, index, value, size in obj.functions:
        if value or not any(re.search(p + r"17h[0-9a-f]{16}E", symbol) for p in patterns):
            continue
        section = obj.sections[index]["name"]
        (_, body, _, cie, cfi, lsda), = [r for r in u.object_frames(obj, {size}) if r[0] == symbol]
        fields, tables, locations = [], {}, {}
        for pos, kind, label, addend in obj.relocations(section):
            fields.append(dict(offset=pos, width=4, kind=kind, symbol=re.sub(r"\.llvm\.\d+$", "", label), addend=addend))
            if kind == DATA and label.startswith(".data.rel.ro") and len(obj.data[label]) == 24:
                # A panic location: file (&str), line, column.
                (at, k, text, add), = obj.relocations(label)
                size, line, column = struct.unpack_from("<QII", obj.data[label], 8)
                require(at == 0 and k == 1 and not any(obj.data[label][:8]), "location cell")
                locations[str(pos)] = dict(file=obj.data[text][add:add + size].decode(), line=line, column=column)
            elif kind == DATA:
                # A jump table: each entry is the case offset from the table start.
                cells = list(obj.relocations(label))
                require(not any(obj.data[label]) and len(obj.data[label]) == 4 * len(cells), "table data")
                require(all((at, k, s) == (4 * i, 2, section) for i, (at, k, s, _) in enumerate(cells)), "table cells")
                tables[pos] = [a - at for at, _, _, a in cells]
        rows.append(dict(source=source, symbol=symbol.split(".llvm.")[0], body=body.hex(), relocations=fields,
                         tables=tables, locations=locations, cie=cie.hex(), cfi=cfi.hex(), lsda=lsda and lsda.hex()))
    return rows


def imports(image):
    """Map GOT slots and the PLT stubs that use them to dynamic symbol names."""
    names = {}
    for table in (".rela.dyn", ".rela.plt"):
        section = image.named[table]
        for at in range(section["offset"], section["offset"] + section["size"], 24):
            pos, info, addend = struct.unpack_from("<QQq", image.blob, at)
            if info & 0xffffffff in (6, 7) and not addend:
                sym = image.named[".dynsym"]["offset"] + (info >> 32) * 24
                name = image.named[".dynstr"]["offset"] + struct.unpack_from("<I", image.blob, sym)[0]
                names[pos] = image.blob[name:image.blob.index(b"\0", name)].decode()
    plt = image.named[".plt"]
    stubs = {}
    for entry in range(plt["address"], plt["address"] + plt["size"], 16):
        at = image.offset(entry)
        if image.blob[at:at+2] == b"\xff\x25":
            slot = entry + 6 + struct.unpack_from("<i", image.blob, at + 2)[0]
            if slot in names:
                stubs[names[slot]] = entry
    return names, stubs


def place(frames, names, stubs, start, plan, row):
    body, fields = bytes.fromhex(row["body"]), row["relocations"]
    relative = frames.image.relative()
    require(len(fields) == len(plan), "operand count")
    placed = bytearray(body)
    for field, (part, kind, where) in zip(fields, plan, strict=True):
        require(part in field["symbol"] and field["kind"] in {GOT: (9, 41), LOC: (DATA,)}.get(kind, (kind,))
                and field["addend"] == -4, f"operand {field['symbol']}")
        if kind == GOT:
            address, held = where
            require((names if isinstance(held, str) else relative).get(address) == held, "GOT slot")
        elif kind == LOC:
            address = where
            loc, native = row["locations"][str(field["offset"])], frames.read(where, 24)
            size, line, column = struct.unpack_from("<QII", native, 8)
            text = relative.get(where)
            require(text is not None and not any(native[:8]) and size == len(loc["file"].encode())
                    and frames.read(text, size) == loc["file"].encode()
                    and (line, column) == (loc["line"], loc["column"]), "panic location")
        elif isinstance(where, str):
            address = stubs[where]
        else:
            address = where
            require(kind == DATA or address in frames.at, "callee start")
        pos = field["offset"]
        require(body[pos:pos+4] == bytes(4), "object operand")
        struct.pack_into("<i", placed, pos, address - 4 - start - pos)
        if kind == DATA:
            cases = {int(k): v for k, v in row["tables"].items()}[pos]
            native = struct.unpack(f"<{len(cases)}i", frames.read(address, 4 * len(cases)))
            require([address + x - start for x in native] == cases, "jump table")
    return bytes(placed)


def bind(bound, row, plan):
    """One function of one build may not stand for two addresses."""
    build = row["copy"]
    for field, (_, _, where) in zip(row["relocations"], plan, strict=True):
        if "_ZN" in field["symbol"]:
            key = build, row["source"], field["symbol"]
            require(bound.setdefault(key, where) == where, f"two addresses for {field['symbol']}")


def check(frames, rows):
    names, stubs = imports(frames.image)
    records, bound = [], {}
    for start, (name, pattern, plan) in sorted(TARGETS.items()):
        native = frames.get(start)
        target = frames.read(start, native["size"])
        errors = []
        for row in rows:
            if row["copy"] != copy_of(start) or not re.search(pattern + "17h", row["symbol"]):
                continue
            seen = dict(bound)
            try:
                # One rebuilt instance stands for one start only.
                require(seen.setdefault((row["copy"], row["source"], row["symbol"]), start) == start, "instance reused")
                bind(seen, row, plan)
                require(place(frames, names, stubs, start, plan, row) == target, "placed text")
                pad = u.compare(native, frames.read, bytes.fromhex(row["cie"]), bytes.fromhex(row["cfi"]),
                                row["lsda"] and bytes.fromhex(row["lsda"]))
                bound = seen
                break
            except ValueError as error:
                errors.append(str(error))
        else:
            raise ValueError(f"{name} {start:#x} {copy_of(start)}: {errors}")
        body = bytes.fromhex(row["body"])
        metrics = d.compare(body, target, row["relocations"])
        require(metrics["relocation_qualified"], "comparison")
        records.append(dict(name=name, start=start, end=start + len(target), source=row["source"], copy=row["copy"],
                            symbol=row["symbol"], trailing_nops=pad, target_body_sha256=d.digest(target),
                            source_body_sha256=d.digest(body), relocations=row["relocations"],
                            comparison=metrics, body=body))
        if name in DEPENDENCY:
            records[-1]["dependency"] = DEPENDENCY[name]
    return records


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--rebuild", action="store_true")
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    frames = u.Frames(d.read_target(d.NODE.read_bytes()))
    path, raw = HERE / "records.json", HERE / "rebuilt.hex"
    rows = compile_sources() if args.rebuild or args.write else json.loads(path.read_text())["objects"]
    records, text = check(frames, rows), ""
    for r in records:
        r["source_offset"] = len(text) // 2
        text += r.pop("body").hex()
    result = dict(target_sha256=d.SHA, flags=FLAGS, sources={n: d.digest((HERE / n).read_bytes()) for n in SOURCES},
                  objects=rows, records=records)
    for file, value in ((path, json.dumps(result, indent=1, sort_keys=True) + "\n"), (raw, text + "\n")):
        if args.write:
            file.write_text(value)
        require(file.read_text() == value, f"{file.name} differs")
    print("node115", d.SHA)
    for r in records:
        size = r["end"] - r["start"]
        print(f"{r['name']} {r['start']:#x}..{r['end']:#x} raw {r['comparison']['raw_equal_bytes']}/{size}, "
              f"{len(r['relocations'])} operands placed")
    print(len(records), "FDEs", sum(r["end"] - r["start"] for r in records), "bytes")


if __name__ == "__main__":
    main()
