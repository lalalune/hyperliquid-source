"""RE-011 #3922. Trace and compare growth of the simulation account cache. MIT."""
import argparse
import io
import json
import os
import struct
import subprocess
import tempfile
from pathlib import Path

from integrated import TARGET, WAVE
from rebuild import (BASIC, HERE, byte_progress, decode, digest, measure, name, place, readers,
                     registry, require, rpc, unwind)

RESERVE, CAPACITY = 0x4efcfc0, 0x4ef94a0
MESSAGE, LOCATION, VECTOR = 0x49bd80, 0x641cc98, 0x454f80
DOC, BIN = HERE/"reserve.json", HERE/"reserve.bin"
GOT = {
    "foldhash::seed::global::GLOBAL_SEED_STORAGE": (0x64dfa78, 0x64ffe90),
    "_rjem_sdallocx": (0x64df4a0, 0x635de30),
    "_rjem_malloc": (0x64df480, 0x6355830),
    "_rjem_mallocx": (0x64df590, 0x63577f0),
    "core::panicking::panic_fmt": (0x64df6b8, 0x1680e80),
    "alloc::alloc::handle_alloc_error": (0x64df490, 0x141e251),
}
IMPORTS = {"memcpy": 0x64df508, "memmove": 0x64df568, "memset": 0x64df750}


def compile_probe(folder, variant=False):
    deps = TARGET/"release/deps"
    args = ["rustc", "+1.95.0", "--edition=2021", "-O", "-Coverflow-checks=yes",
            "-Ccodegen-units=16", "-L", f"dependency={deps}", "--out-dir", str(folder),
            "-Clto=thin", "-Cpanic=abort", "-Cllvm-args=-inlinehint-threshold=290",
            "-Cllvm-args=-import-instr-limit=2000", "--crate-name", "db"]
    args.extend(["--emit=obj"] if variant else ["-Csave-temps", "-Clinker=true"])
    for dep in ("revm_database", "tikv_jemallocator"):
        lib, = deps.glob(f"lib{dep}-*.rlib")
        args.extend(["--extern", f"{dep}={lib}"])
    subprocess.run([*args, HERE/"reserve.rs"], check=True, env=dict(os.environ, RAYON_NUM_THREADS="4"))
    for path in folder.glob("db.db.*o"):
        obj = unwind.Object(path.read_bytes())
        for f in obj.functions():
            if "reserve_rehash" in f[0][0] and f[3] > 1600:
                yield (obj, *f)


def definitions(folder):
    defs = {}
    for path in folder.glob("db.hashbrown-*.o"):
        obj = unwind.Object(path.read_bytes())
        for nm, _, sh, val, size in obj.syms:
            if sh and size in (24, 28):
                defs[obj.text(nm)] = obj, sh, val, size
    return defs


def panic(image, definition):
    obj, sh, val, size = definition
    raw = obj.section(sh)[val:val+size]
    if size == 28:
        require(raw == b"Hash table capacity overflow" == image.read(MESSAGE, size, ".rodata"),
                "panic message")
        return MESSAGE, raw.decode()
    require(raw == struct.pack("<QQII", 0, 42, 37, 40) ==
            image.read(LOCATION, 24, ".data.rel.ro"), "panic record")
    kind, index, delta = obj.relocations(sh)[val]
    _, _, section, base, _ = obj.syms[index]
    path = obj.section(section)[base+delta:base+delta+43]
    require(kind == 1 and image.relative[LOCATION] == 0x43acee and
            path == b"/rust/deps/hashbrown-0.16.1/src/raw/mod.rs\0" ==
            image.read(0x43acee, 43, ".rodata"), "panic path")
    return LOCATION, path[:-1].decode()+":37:40"


def bind(image, funcs, defs, row, body, code):
    obj, _, sec, pos, _ = funcs[row["start"]]
    for field in row["relocations"]:
        kind, index, _ = obj.relocations(sec)[pos+field["offset"]]
        text, _, sh, value, _ = obj.syms[index]
        key = obj.text(text)
        sym = name(key)
        if kind == 4:
            cap = funcs[CAPACITY]
            require(cap[0] is obj and (sh, value) == cap[2:4], "local constructor")
            ref, sym = CAPACITY, name(cap[1][0])
        elif kind == 9:
            if sym in IMPORTS:
                ref = IMPORTS[sym]
            else:
                ref, dest = GOT[sym]
                require(image.relative[ref] == dest, "GOT addend")
                field["destination"] = dest
        elif kind == 2 and sh:
            require(obj.section(sh)[value:value+16] == bytes([128])*16 ==
                    image.read(VECTOR, 16, ".rodata"), "control vector")
            ref, sym = VECTOR, "16 control bytes"
        else:
            require(kind == 2, "unexpected RELA")
            ref, sym = panic(image, defs[key])
        field.update(reference=ref, symbol=sym)
    place(row, body, code)


def compare(image, target):
    with tempfile.TemporaryDirectory(dir="work") as tmp:
        root = Path(tmp)
        reserve, = compile_probe(root)
        obj = reserve[0]
        cap, = [f for f in obj.functions() if "fallible_with_capacity" in f[0][0]]
        funcs = {RESERVE: reserve, CAPACITY: (obj, *cap)}
        defs = definitions(root)
        rows = []
        for address in (RESERVE, CAPACITY):
            row, body, code = measure(funcs[address], address, image, target)
            bind(image, funcs, defs, row, body, code)
            if address == RESERVE:
                blob = body
                fields = row["relocations"]
                matches = [a for a, end in image.fdes.items() if end-a == len(body) and
                           byte_progress.compare(body, image.read(a, len(body), ".text"),
                                                 fields)["relocation_qualified"]]
                require(matches == [RESERVE], "twin")
                for j, field in enumerate(fields):
                    require(not byte_progress.compare(body, code, fields[:j]+fields[j+1:])[
                        "relocation_qualified"], "omitted mask")
                    bad = bytearray(code)
                    bad[field["offset"]] ^= 8
                    require(byte_progress.compare(body, bad, fields)["relocation_qualified"], "mask")
                    try:
                        place(row, body, bad)
                    except ValueError as error:
                        require(str(error) == "placement", "unexpected rejection")
                    else:
                        raise ValueError("redirect accepted")
            rows.append(row)
    return rows, blob


def xref(image, target):
    elf = rpc.ELFFile(io.BytesIO(image.data))
    dyn = elf.get_section_by_name(".dynsym")
    imports = {r["r_offset"]: dyn.get_symbol(r["r_info_sym"]).name
               for r in elf.get_section_by_name(".rela.dyn").iter_relocations()
               if r["r_info_type"] == 6}
    require(all(imports[p] == sym for sym, p in IMPORTS.items()), "GLOB_DAT")
    ins, row = decode(image, BASIC)
    checks = {0x294ea22: ("cmp", "qword ptr [rbx + 0x28], 0"),
              0x294ea27: ("je", "0x294eed5"), 0x294eed5: ("lea", "rdi, [rbx + 0x18]"),
              0x294eed9: ("lea", "rdx, [rbx + 0x38]"), 0x294eedd: ("mov", "esi, 1"),
              0x294eee2: ("mov", "ecx, 1"), 0x294eeed: ("jmp", "0x294ea2d")}
    require(all(ins[k] == v for k, v in checks.items()), "reserve guard")
    raw = image.read(0x294eee7, 6, ".text")
    require(raw[:2] == b"\xff\x15" and 0x294eeed+struct.unpack_from("<i", raw, 2)[0] ==
            0x64e6c88 and image.relative[0x64e6c88] == RESERVE, "reserve call")
    return dict(**row, fde=target.frame(BASIC)["fde"], site=0x294eee7, slot=0x64e6c88,
                guard=image.read(0x294ea22, 11, ".text").hex(),
                growth=image.read(0x294eed5, 29, ".text").hex())


def register(row):
    source, proof = [str(p.relative_to(Path.cwd())) for p in (BIN, DOC)]
    ident = "node115-i3922-account-growth-4efcfc0"
    for w in registry.load()["windows"]:
        if w["target"] == "node115" and w["start"] < row["end"] and RESERVE < w["end"]:
            require(w["id"] == ident and w["source"]["body_sha256"] == row["source_body_sha256"],
                    f"overlap {w['id']}")
    entry = dict(id=ident, component="evm-rpc", target="node115", start=RESERVE, end=row["end"],
                 dependency="vendored-crates", label="REVM account map growth (0x4efcfc0)",
                 target_body_sha256=row["target_body_sha256"],
                 source=dict(path=source, encoding="binary", offset=0,
                             body_sha256=row["source_body_sha256"]),
                 source_kind="Unplaced rustc ThinLTO hashbrown account table growth",
                 boundary_basis="Full FDE, CFA, cache lookup xref and 13 fields in reserve.py",
                 evidence=proof, relocations=dict(path=proof, pointer=["records", 0, "relocations"]))
    registry.upsert_windows([entry], shard="research/byte-windows/fp-evm-rpc.json",
                            evidence={p: digest(Path(p).read_bytes()) for p in (source, proof)})


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true")
    parser.add_argument("--register", action="store_true")
    args = parser.parse_args()
    require(digest((WAVE/"Cargo.lock").read_bytes()) ==
            "ff6f323a6e2bf2663985c0fdba04a9c8a82c5dc5c2515078928d9ac0c51034a1", "lock")
    image, target = readers.Image(), unwind.load_target()
    rows, blob = compare(image, target)
    require((rows, blob) == compare(image, target), "build drift")
    with tempfile.TemporaryDirectory(dir="work") as tmp:
        control, = compile_probe(Path(tmp), True)
        obj, _, sec, pos, n = control
        require(n == 1705, "object-only control")
        mismatch = dict(length=n, sha256=digest(obj.section(sec)[pos:pos+n]))
    doc = dict(target_sha256=readers.SHA, records=rows[:1], witnesses=rows[1:],
               lookup=xref(image, target), object_only=mismatch)
    data = (json.dumps(doc, indent=2, sort_keys=True)+"\n").encode()
    if args.write:
        BIN.write_bytes(blob)
        DOC.write_bytes(data)
    require(BIN.read_bytes() == blob and DOC.read_bytes() == data, "packet drift")
    print("RE-011 #3922 node #115", readers.SHA)
    print("two builds agree, unique qualified FDE", digest(blob))
    for row in rows:
        print(hex(row["start"]), hex(row["end"]), row["bytes"], row["raw_equal_bytes"],
              row["equal_non_relocation_bytes"], len(row["relocations"]), row["placed_sha256"])
    print("object only", n, mismatch["sha256"])
    print("short range, opcode, all omitted fields and redirects rejected")
    if args.register:
        register(rows[0])
