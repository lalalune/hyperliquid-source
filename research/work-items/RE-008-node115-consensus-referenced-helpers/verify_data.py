#!/usr/bin/env python3
"""Resolve the 69 .data.rel.ro targets in the frozen RE-008 reference set."""
import argparse
from collections import Counter, defaultdict
import json
import os
from pathlib import Path
import struct
import subprocess
import tempfile

from verify_helpers import THIS, ROOT, SHA, SERDE, PATH, Object, Target, MD, check, sha, table

GROUPS = {
    "RETIRED": (0x641ee30, 0x6464440, 0x6499858),
    "VOTES": (0x642f0c0, 0x6475fe0, 0x649c1b8),
    "CATEGORIES": (0x642f1a0, 0x6476010, 0x649c1e8),
    "HEIGHT": (0x643f9a8, 0x648ae58, 0x64b5f10),
    "SLOT": (0x64401c8, 0x648b428, 0x64a7c38),
}
SERDE_CORE = SERDE.parent / "serde_core-1.0.229"
REMAP = [f"--remap-path-prefix={SERDE}={PATH}",
         f"--remap-path-prefix={SERDE_CORE}={Path(PATH).parent}/serde_core"]


def compile_objects(temp):
    out = temp / "out"
    flags = ["-Crelocation-model=pie", *REMAP]
    env = dict(os.environ, CARGO_HOME=str(temp / "empty"), CARGO_TARGET_DIR=str(out),
               CARGO_BUILD_JOBS="3", CARGO_ENCODED_RUSTFLAGS="\x1f".join(flags))
    subprocess.run(["cargo", "+1.95.0", "rustc", "--offline", "--locked", "--release",
                    "--manifest-path", str(THIS / "Cargo.toml"), "--lib", "--", "--emit=obj"],
                   check=True, env=env, cwd=ROOT)
    libs = out / "release/deps"
    obj, = sorted(libs.glob("reference_json-*.o"))
    cmd = ["rustc", "+1.95.0", "--edition=2021", "--crate-type=lib", "-Copt-level=3",
           "-Coverflow-checks=yes", "-Ccodegen-units=1", *flags, "--emit=obj",
           "-L", f"dependency={libs}"]
    for package in ["serde", "serde_json"]:
        dep, = sorted(libs.glob(f"lib{package}-*.rlib"))
        cmd.extend(["--extern", f"{package}={dep}"])
    static = temp / "data.o"
    subprocess.run(cmd + [str((THIS / "data.rs").relative_to(ROOT)), "-o", str(static)],
                   check=True, cwd=ROOT)
    return Object(static.read_bytes()), Object(obj.read_bytes())


def locations(objects):
    results = {}
    for obj in objects:
        for idx, name in enumerate(obj.names):
            if not name.startswith(".data.rel.ro") or ".rela"+name not in obj.idx:
                continue
            raw = obj.body(idx)
            if len(raw) != 24:
                continue
            for off, typ, add, _, sid, value in obj.relocs(idx):
                if off or typ != 1:
                    continue
                ptr, length, line, col = struct.unpack("<QQII", raw)
                filename = obj.body(sid)[value+add:value+add+length]
                if filename.startswith(b"/home/ubuntu/hl/code_Mainnet/z_vendor/serde_"):
                    check(ptr == 0 and len(filename) == length, "source Location")
                    results[filename, line, col] = raw
    return results


def static_strings(obj, target, name, addr, calls):
    (symbol, sid, size), = [(sym, idx, n) for sym, k, idx, val, n in obj.syms
                            if k == 1 and not val and name+"17h" in sym]
    src = obj.body(sid)
    check(len(src) == size and not size % 16 and
          target.read(".data.rel.ro", addr, size) == src, name)
    strings = []
    for index, (off, typ, add, _, idx, value) in enumerate(obj.relocs(sid)):
        check(off == 16*index and typ == 1, "string pointer source")
        ptr, length = struct.unpack_from("<QQ", src, off)
        at = target.relative[addr+off]
        data = obj.body(idx)[value+add:value+add+length]
        check(ptr == 0 and length == len(data) and data == target.read(".rodata", at, length),
              "string bytes")
        strings.append(dict(offset=off, target=at, text=data.decode(), source_addend=add+value))
    check(len(strings)*16 == size, "slice extent")
    witnesses = []
    for r in calls:
        start = int(r["start"], 16)
        ins = list(MD.disasm(target.body(start), start))
        pos, = [i for i, x in enumerate(ins) if x.address == int(r["pc"], 16)]
        check(ins[pos].address+ins[pos].size+ins[pos].disp == addr, "caller pointer")
        if name != "RETIRED":
            # A neighboring field list is frequently contiguous in rodata.
            # Bound each table with the element count at the caller.
            witness = next((i for i in ins[pos+1:pos+9] if i.mnemonic == "mov" and
                            i.op_str in (f"ecx, {size//16}", f"r8d, {size//16}")), None)
            check(witness is not None, ("missing count", r["pc"], name))
            witnesses.append(dict(pc=witness.address, mov=witness.op_str, raw=witness.bytes.hex()))
    return dict(kind="strings", name=name, source_symbol=symbol, raw=src.hex(),
                strings=strings, count_witnesses=witnesses)


def vtable(target, addr):
    # Only claim the prefix through the observed code pointer(s). A
    # following relative relocation alone does not prove another method.
    extent = 48 if addr == 0x64078f8 else 32
    raw = target.read(".data.rel.ro", addr, extent)
    zero, size, align = struct.unpack_from("<QQQ", raw)
    check(zero == 0 and align in (1, 4, 8) and size and size % align == 0, "vtable header")
    slots = []
    for offset in range(0, extent, 8):
        pointer = addr+offset
        if offset in (8, 16) or offset == 0 and pointer not in target.relative:
            check(pointer not in target.relative, "size and alignment")
            continue
        dest = target.relative[pointer]
        check(raw[offset:offset+8] == bytes(8) and dest in target.ends, "code pointer")
        slots.append(dict(offset=offset, target=dest, end=target.ends[dest],
                          sha256=sha(target.body(dest))))
    return dict(kind="vtable-prefix", size=size, alignment=align, raw=raw.hex(), slots=slots)


def verify(objects, target):
    source = locations(objects)
    groups = {v: k for k, vas in GROUPS.items() for v in vas}
    calls = defaultdict(list)
    for r in table("operands.tsv"):
        calls[r["destination"]].append(r)
    results = []
    for r in table("targets.tsv"):
        if r["section"] != ".data.rel.ro":
            continue
        addr = int(r["address"], 16)
        refs = calls[r["address"]]
        raw = target.read(".data.rel.ro", addr, 24)
        check(raw.hex() == r["probe_hex"] and refs, "baseline")
        if addr in groups:
            row = static_strings(objects[0], target, groups[addr], addr, refs)
        elif ".rs:" in r["data"]:
            ptr, n, line, column = struct.unpack("<QQII", raw)
            dest = target.relative[addr]
            filename = target.read(".rodata", dest, n)
            check(not ptr and r["data"] == f"{dest:#x}/{filename.decode()}:{line}:{column}",
                  "Location binding")
            matched = (filename, line, column) in source
            if matched:
                check(source[filename, line, column] == raw, "source record")
            else:
                check(addr in (0x649cd58, 0x649cd70, 0x64b8cf0, 0x64b0ef0), "new location")
            row = dict(kind="compiled-location" if matched else "observed-location",
                       target=dest, path=filename.decode(), line=line, column=column, raw=raw.hex())
        else:
            row = vtable(target, addr)
        results.append(dict(start=addr, callers=[r["pc"] for r in refs], **row))
    return dict(target_sha256=SHA, records=results)


def controls(objects, target):
    # Simulate corruption in the parsed map only. The artifact stays read-only.
    for slot, reason in [(0x642f0c0, "string bytes"), (0x6430190, "Location binding"),
                         (0x64b6ae0+24, "code pointer")]:
        original = target.relative[slot]
        target.relative[slot] += 1
        try:
            verify(objects, target)
        except ValueError as exc:
            check(str(exc) == reason, ("unexpected rejection", str(exc)))
        else:
            raise ValueError(("corruption accepted", hex(slot)))
        finally:
            target.relative[slot] = original
    print("PASS rejected string, path and method pointer corruptions")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--write", action="store_true")
    args = ap.parse_args()
    target = Target()
    runs = []
    for _ in range(2):
        with tempfile.TemporaryDirectory(dir=ROOT / "work") as tmp:
            objects = compile_objects(Path(tmp))
            runs.append(verify(objects, target))
    controls(objects, target)
    doc, duplicate = runs
    check(doc == duplicate, "independent data builds")
    rows = doc["records"]
    counts = Counter(r["kind"] for r in rows)
    check(counts == {"compiled-location": 22, "observed-location": 4,
                     "vtable-prefix": 28, "strings": 15}, counts)
    print(SHA, len(rows), "data references", dict(counts))
    print(sum(len(r["callers"]) for r in rows), "caller operands",
          sum(len(r.get("strings", [])) for r in rows), "strings",
          sum(len(r.get("slots", [])) for r in rows), "code pointers")
    path = THIS / "data.json"
    raw = (json.dumps(doc, indent=2)+"\n").encode()
    if args.write:
        path.write_bytes(raw)
    check(path.read_bytes() == raw, "data.json")
    print("PASS data.json", sha(raw))


if __name__ == "__main__":
    main()
