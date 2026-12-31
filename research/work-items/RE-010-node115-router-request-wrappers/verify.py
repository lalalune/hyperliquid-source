#!/usr/bin/env python3
"""Compare nine router request wrappers, each in its direct and timed copy, with rebuilt Rust."""
import argparse
import importlib.util
import json
import os
from pathlib import Path
import platform
import re
import struct
import sys
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent
ITEMS = HERE.parent
HARNESS = ITEMS / "RE-010-node115-end-block-caller/harness"
SPEC = importlib.util.spec_from_file_location("wrappers_unwind", ITEMS / "RE-010-node115-dispatch-unwind/verify.py")
u = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(u)
d = u.d
require = d.require
SOURCES = ("main.rs", "near.rs", "far.rs", "types.rs")
FLAGS = ("--crate-type bin --edition 2021 --emit=obj -Copt-level=3 -Coverflow-checks=yes "
         "-Ccodegen-units=16 -Clto=thin -Csave-temps --crate-name probe").split()
# The compared objects are Linux x86-64 ELF. On that host the commands are unchanged; a compiler on
# another host has to be told so, for the cargo dependency build as well as the rustc rebuild.
CROSS_FLAGS = [] if (sys.platform, platform.machine()) == ("linux", "x86_64") else ["--target=x86_64-unknown-linux-gnu"]
PLT, GOT = 4, 9
# (marker, relocation kind, direct copy, timed copy). A GOT row names the slot and what it holds.
MALLOC = ("malloc", GOT, (0x64df480, 0x6355830))
MEMCPY = ("memcpy", GOT, (0x64df508, "memcpy"))
ALLOC_ERROR = ("handle_error", GOT, (0x64df498, 0x141e264))
TARGETS = {
    "reserve": ((0x285e2d0, 0x58c2300), [("reserve_inner", PLT, 0x2c69b70, 0x55f5cc0)]),
    "vote_global": ((0x29492f0, 0x543aed0), [("copy_global", PLT, 0x2936420, 0x542ddb0),
                                             ("vote_inner", PLT, 0x2bf00f0, 0x54cd440)]),
    "distribute": ((0x283cf80, 0x5330160), [("distribute_inner", PLT, 0x2bddac0, 0x54a6000)]),
    "delegate": ((0x2385470, 0x532f800), [("delegate_inner", PLT, 0x2c68bb0, 0x55f3d50)]),
    "gov_vote": ((0x2457a50, 0x59d7ab0), [("gov_vote_inner", GOT, (0x64e5bc0, 0x3c33f10))]),
    "link": ((0x2cf8e00, 0x58c07d0), [("link_finish", GOT, (0x64e7a80, 0x469fe90)),
                                      ("link_start", PLT, 0x2c78640, 0x5611bd0)]),
    "finalized": ((0x2986330, 0x58c3ad0), [("clone_subtree", PLT, 0x246add0, 0x523bda0),
                                           ("finalized_inner", GOT, (0x64e6dd0, 0x44d7f10)),
                                           ("anon.", 2, 0x64304c0, 0x64a3eb8),
                                           ("unwrap_failed", GOT, (0x64df830, 0x1680c10))]),
    "csigner": ((0x2b70940, 0x5aad730), [("is_validator", GOT, (0x64e7738, 0x3c3b2b0)),
                                         ("csigner_inner", GOT, (0x64e7740, 0x3c3c260))]),
    "stream": ((0x285e110, 0x514b820), [MALLOC, MEMCPY, ("stream_inner", PLT, 0x2befe20, 0x54ccc20), ALLOC_ERROR]),
}
COPIES = ("direct", "timed")
LOCATION = b"/rustc/59807616e1fa2540724bfbac14d7976d7e4a3860/library/alloc/src/collections/btree/map.rs", 306, 46


def collect(rows, copy, objects):
    for obj in objects:
        for symbol, index, value, size in obj.functions:
            match = re.match(r"_ZN5probe(\d+)(\w+)17h[0-9a-f]{16}E$", symbol)
            name = match and match[2][:int(match[1])]
            if name not in TARGETS or value:
                continue
            section = obj.sections[index]["name"]
            body = obj.data[section]
            (_, _, _, cie, cfi, lsda), = [r for r in u.object_frames(obj, {size}) if r[0] == symbol]
            require(len(body) == size and lsda is None, "function section")
            fields = [dict(offset=p, width=4, kind=k, symbol=re.sub(r"\.llvm\.\d+$", "", s), addend=a)
                      for p, k, s, a in obj.relocations(section)]
            data = [location(objects, s) for _, k, s, _ in obj.relocations(section) if k == 2]
            rows.setdefault(name, []).append(dict(copy=copy, symbol=symbol, body=body.hex(), relocations=fields,
                                                  cie=cie.hex(), cfi=cfi.hex(), locations=data))


def compile_sources():
    work = d.ROOT / "work"
    work.mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir=work) as tmp:
        tmp = Path(tmp)
        env = dict(os.environ, CARGO_TARGET_DIR=str(tmp / "deps"))
        if CROSS_FLAGS and "X86_64_UNKNOWN_LINUX_GNU_JEMALLOC_OVERRIDE" not in env and "JEMALLOC_OVERRIDE" not in env:
            # Only the Rust rlib is read; cross-compiling C jemalloc is unnecessary off Linux.
            stub = tmp / "libjemalloc.a"
            stub.write_bytes(b"!<arch>\n")
            env["X86_64_UNKNOWN_LINUX_GNU_JEMALLOC_OVERRIDE"] = str(stub)
        subprocess.run(["cargo", "+1.95.0", "build", "--quiet", "--locked", "--release", "--offline", "-p", "probe", *CROSS_FLAGS],
                       cwd=HARNESS, check=True, env=env)
        deps = tmp / "deps" / (CROSS_FLAGS[0].removeprefix("--target=") if CROSS_FLAGS else "") / "release/deps"
        lib, = deps.glob("libtikv_jemallocator-*.rlib")
        rows = {}
        # The two routers are separate compilations in the node, so each copy has its own build.
        for copy in COPIES:
            out = tmp / copy
            out.mkdir()
            for name in SOURCES:
                (out / name).write_bytes((HERE / name).read_bytes())
            subprocess.run(["rustc", "+1.95.0", *FLAGS, *CROSS_FLAGS, "--cfg", copy, "-Awarnings", "-L", f"dependency={deps}",
                            "--extern", f"tikv_jemallocator={lib}", "main.rs"], cwd=out, check=True)
            collect(rows, copy, [d.Object(p.read_bytes()) for p in sorted(out.glob("probe.*.rcgu.o"))
                                 if p.read_bytes()[:4] == b"\x7fELF"])
    require(rows.keys() == TARGETS.keys(), "compiled set")
    return rows


def constant(objects, label):
    """Find a data constant. LLVM may keep it in the object of another codegen unit."""
    names = [label] if label.startswith(".") else [f".{kind}.{label}" for kind in ("data.rel.ro", "rodata")]
    (obj, section), = [(o, n) for o in objects for n in names if n in o.data]
    return obj, section


def location(objects, label):
    """Decode the core::panic::Location that an operand refers to."""
    obj, section = constant(objects, label)
    (pos, info, addend), = struct.iter_unpack("<QQq", obj.data[".rela" + section])
    name, index, value, _ = obj.symbols[info >> 32]
    size, line, column = struct.unpack("<QII", obj.data[section][8:24])
    require((pos, info & 0xffffffff) == (0, 1) and len(obj.data[section]) == 24, "object location")
    if index:  # merged strings: the path starts at the symbol value plus the addend
        text = obj.data[obj.sections[index]["name"]][value+addend:]
    else:
        owner, where = constant(objects, name)
        text = owner.data[where][addend:]
    return [text[:size].decode(), line, column]


def imports(image):
    names = {}
    for pos, kind, addend, index in image.relocations():
        if pos == MEMCPY[2][0]:
            require((kind, addend) == (6, 0), "GLOB_DAT")
            sym = image.named[".dynsym"]["offset"] + index * 24
            at = image.named[".dynstr"]["offset"] + struct.unpack_from("<I", image.blob, sym)[0]
            names[pos] = image.blob[at:image.blob.index(b"\0", at)].decode()
    return names


def place(frames, slots, start, copy, plan, body, fields):
    """Check each operand against the plan and return the fully placed function."""
    require(len(fields) == len(plan), "operand count")
    placed = bytearray(body)
    for field, (marker, kind, *where) in zip(fields, plan, strict=True):
        require(marker in field["symbol"] and field["kind"] in ((9, 41) if kind == GOT else (kind,))
                and field["addend"] == -4, f"operand {field['symbol']}")
        if kind == GOT:
            address, held = where[0]
            require(slots.get(address) == held, "GOT slot")
            if isinstance(held, int):
                require(held in frames.at or held == 0x6355830, "GOT function")
        else:
            address = where[copy]
            require(kind == 2 or address in frames.at, "callee start")
        pos = field["offset"]
        require(body[pos:pos+4] == bytes(4), "object operand")
        struct.pack_into("<i", placed, pos, address - 4 - start - pos)
    return bytes(placed)


def check(frames, rows):
    relative = frames.image.relative()
    slots = {**relative, **imports(frames.image)}
    records, bound = [], {}
    for name, (starts, plan) in TARGETS.items():
        for copy, start in enumerate(starts):
            native = frames.get(start)
            target = frames.read(start, native["size"])
            errors = []
            for row in (r for r in rows[name] if r["copy"] == COPIES[copy]):
                body, seen = bytes.fromhex(row["body"]), dict(bound)
                try:
                    # One function of one build may not stand for two addresses.
                    for field, (_, kind, *where) in zip(row["relocations"], plan, strict=True):
                        address = where[0] if kind == GOT else where[copy]
                        if "_ZN" in field["symbol"]:
                            require(seen.setdefault((copy, field["symbol"]), address) == address, "two addresses")
                    require(place(frames, slots, start, copy, plan, body, row["relocations"]) == target, "placed text")
                    pad = u.compare(native, frames.read, bytes.fromhex(row["cie"]), bytes.fromhex(row["cfi"]), None)
                    bound = seen
                    break
                except ValueError as error:
                    errors.append(str(error))
            else:
                raise ValueError(f"{name} {start:#x}: {errors}")
            for found, (_, kind, *where) in zip(row["locations"], [p for p in plan if p[1] == 2], strict=True):
                at = where[copy]
                path, line, column = LOCATION
                require(found == [path.decode(), line, column], "object location")
                require(frames.read(relative[at], len(path)) == path and
                        struct.unpack("<QII", frames.read(at + 8, 16)) == (len(path), line, column), "node location")
            metrics = d.compare(body, target, row["relocations"])
            require(metrics["relocation_qualified"], "comparison")
            records.append(dict(name=name, copy=COPIES[copy], start=start,
                                end=start + len(target), symbol=row["symbol"], trailing_nops=pad,
                                target_body_sha256=d.digest(target), source_body_sha256=d.digest(body),
                                relocations=row["relocations"], comparison=metrics, body=body))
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
        r["source_offset"], body = len(text) // 2, r.pop("body")
        text += body.hex()
    result = dict(target_sha256=d.SHA, flags=FLAGS, sources={n: d.digest((HERE / n).read_bytes()) for n in SOURCES},
                  objects=rows, records=records)
    for file, value in ((path, json.dumps(result, indent=1, sort_keys=True) + "\n"), (raw, text + "\n")):
        if args.write:
            file.write_text(value)
        require(file.read_text() == value, f"{file.name} differs")
    print("node115", d.SHA)
    for r in records:
        c = r["comparison"]
        size = r["end"] - r["start"]
        print(f"{r['name']} {r['copy']} {r['start']:#x}..{r['end']:#x} raw {c['raw_equal_bytes']}/{size}, "
              f"{len(r['relocations'])} operands placed")
    print(len(records), "FDEs", sum(r["end"] - r["start"] for r in records), "bytes")


if __name__ == "__main__":
    main()
