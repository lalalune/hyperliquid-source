"""RE-008 #3926. Rebuild the connection task spawner and the three-way select, and compare whole #115 FDEs."""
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

# The second tree supplies only what the first lacks (tokio-macros and its dependencies).
VENDORS = ["src/net-utils/vendor", "src/node-runtime/vendor"]
MANIFEST = """[workspace]
[package]
name = "tk"
version = "0.1.0"
edition = "2021"
[dependencies]
tokio = { version = "=1.53.1", features = ["sync", "rt", "macros", "parking_lot", "time", "net", "rt-multi-thread"] }
[profile.release]
overflow-checks = true
lto = "thin"
[patch.crates-io]
"""
FLAGS = ["rustc", "+1.95.0", "--edition=2021", "-Copt-level=3", "-Coverflow-checks=yes", "-Ldependency=DEPS",
         "--extern=tokio=TOKIO"]
NODE = FLAGS+["-Clto=thin", "--crate-type=bin", "--crate-name=node", "-Csave-temps"]
# Executables, as in #115: the tokio context is then an initial-exec thread-local.
BUILDS = {
    "spawn": [FLAGS+["-Cembed-bitcode=yes", "-Ccodegen-units=3", "--crate-type=rlib", "--crate-name=server",
                     "--out-dir=spawn", "server.rs"],
              NODE+["-Ccodegen-units=1", "--extern=server=spawn/libserver.rlib", "--out-dir=spawn", "main.rs"]],
    "select": [NODE+["-Ccodegen-units=2", "--out-dir=select", "select.rs"]],
}
PC32, PLT32, GOTPCREL, GOTTPOFF = 2, 4, 9, 22
TLS_OFFSET = 0xffffeed0
MEMCPY = 0x64df508
# GOT slot: function or data named by its relative relocation.
SLOTS = {0x64df4c0: 0x1680cab, 0x64df520: 0x1681da0, 0x64df6b8: 0x1680e80, 0x64e0510: 0x5ca0d20,
         0x64e0520: 0x5cf3b90, 0x64e1090: 0x1680ba0, 0x64e16c0: 0x64fee40, 0x64e16c8: 0x5cf3050}
TOKIO = "/home/ubuntu/hl/code_Mainnet/z_vendor/tokio/src/"
LOCATIONS = {0x64b8db0: ("node/src/consensus/server.rs", 690, 5), 0x644e500: ("node/src/consensus/server.rs", 242, 25),
             0x64ba550: (TOKIO+"runtime/context/current.rs", 41, 53), 0x64c6648: (TOKIO+"task/coop/mod.rs", 397, 13)}

COPY = ("memcpy", GOTPCREL, MEMCPY)
CONTEXT = ("RUST_STD_INTERNAL_VAL", GOTTPOFF, None)
REGISTER = ("destructors10linux_like8register", GOTPCREL, 0x64e0510)
DROP = ("drop_in_place$LT$server..serve..serve..", PLT32, 0x5a5b750)
RESUME = ("_Unwind_Resume", PLT32, 0x63f0a50)
CLEANUP = ("panic_in_cleanup", GOTPCREL, 0x64df4c0)
POLL = ("Connection$u20$as$u20$core..future..future..Future$GT$4poll", PLT32, 0x2cc02d0)


def data(dest):
    return "anon.", PC32, dest


def destroy(dest):
    return "eager7destroy", PC32, dest


# (build, role, symbol pattern, #115 address, size, one edge per relocation in offset order)
FUNCTIONS = [
    ("spawn", "spawn one connection task", r"server5serve5serve17h", 0x5a77000, 843, [
        COPY, ("NEXT_ID", GOTPCREL, 0x64e16c0), COPY, CONTEXT, DROP, ("fmt..Display$GT$3fmt", GOTPCREL, 0x64e16c8),
        data(0x43b857), data(0x64b8db0), ("9panic_fmt", GOTPCREL, 0x64df6b8), destroy(0x4e39140), REGISTER,
        COPY, COPY, COPY, ("multi_thread6handle6Handle13bind_new_task", PLT32, 0x5aa7150),
        ("current_thread6Handle5spawn", PLT32, 0x5aa76a0), data(0x64ba550),
        ("panic_already_mutably_borrowed", GOTPCREL, 0x64e1090), DROP, DROP, CLEANUP, RESUME, DROP, RESUME, CLEANUP]),
    ("select", "poll three connections from a random start", r"PollFn\$LT\$F\$GT\$.*4poll17h", 0x2cde180, 677, [
        CONTEXT, destroy(0x26a05f0), REGISTER, data(0x64c6648), ("context5defer", GOTPCREL, 0x64e0520),
        data(0x64c6730), ("LocalKey$LT$T$GT$4with", PLT32, 0x5ce2080), *[POLL]*7, COPY, POLL, COPY, POLL, COPY,
        data(0x644e500), ("panic_const_add_overflow", GOTPCREL, 0x64df520)]),
]


def build():
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as tmp:
        tmp = Path(tmp)
        for tree in reversed(VENDORS):
            shutil.copytree(ROOT / tree, tmp / "vendor", dirs_exist_ok=True)
        crates = {}
        for crate in sorted(d.name for d in (tmp / "vendor").iterdir()):
            crates.setdefault(crate.rsplit("-", 1)[0], []).append(crate)
        patches = "".join(f'{name} = {{ path = "vendor/{found[0]}" }}\n' for name, found in crates.items())
        (tmp / "src").mkdir()
        (tmp / "src/lib.rs").write_text("")
        (tmp / "Cargo.toml").write_text(MANIFEST+patches)
        subprocess.run(["cargo", "+1.95.0", "build", "--quiet", "--release", "--offline", "--target-dir=target"],
                       check=True, cwd=tmp, stderr=subprocess.DEVNULL)
        deps = "target/release/deps"
        tokio, = (tmp / deps).glob("libtokio-*.rlib")
        for source in (HERE / "source").iterdir():
            shutil.copy(source, tmp)
        for steps in BUILDS.values():
            for args in steps:
                subprocess.run([a.replace("DEPS", deps).replace("TOKIO", f"{deps}/{tokio.name}") for a in args],
                               check=True, cwd=tmp)
        return {name: [f.read_bytes() for f in sorted((tmp / name).glob("*.rcgu.o"))] for name in BUILDS}


def pick(objects, pattern, size):
    """The one function of this name and size."""
    found = [(name, obj.body(index), list(obj.relocs(index))) for obj in objects
             for name, kind, index, value, n in obj.syms
             if kind == 2 and index and value == 0 and n == size and re.search(pattern, name)]
    check(len(found) == 1, (pattern, size, len(found)))
    return found[0]


def analyze(target, objects, role, pattern, start, size, edges):
    actual = target.body(start)
    check(len(actual) == size, "whole FDE")
    symbol, body, rows = pick(objects, pattern, size)
    linked, fields, sites = bytearray(body), [], []
    for (want, kind, dest), (off, typ, add, sym, *_) in zip(edges, rows, strict=True):
        check(typ == kind and add == -4 and body[off:off+4] == bytes(4) and want in sym, ("RELA field", want, sym))
        field = dict(offset=off, type=typ, addend=add, width=4)
        if kind == GOTTPOFF:
            # Linker rewrite of mov reg, [rip+x@gottpoff] to mov reg, imm32; the same ModRM register moves to r/m.
            rex, opcode, modrm = body[off-3:off]
            check(rex & 0xfb == 0x48 and opcode == 0x8b and modrm & 0xc7 == 5, "initial-exec load")
            linked[off-3:off] = bytes([0x48 | (rex & 4) >> 2, 0xc7, 0xc0 | modrm >> 3])
            struct.pack_into("<I", linked, off, TLS_OFFSET)
            field["relaxation"] = "gottpoff-ie-le"
        else:
            struct.pack_into("<i", linked, off, dest+add-start-off)
        fields.append(field)
        sites.append(dict(role=want, destination=dest))
    result = compare(body, actual, fields)
    check(result["relocation_qualified"] and linked == actual, (hex(start), "prediction"))
    masked = {i for f in fields for i in range(f["offset"], f["offset"]+4)}
    rewritten = {f["offset"]-k for f in fields if "relaxation" in f for k in (1, 2, 3)}
    for pos in range(size):
        changed = bytearray(actual)
        changed[pos] ^= 1
        try:
            accepted = compare(body, changed, fields)["relocation_qualified"]
        except ValueError:
            # Only the named rewrite may reject a changed instruction outright.
            check(pos in rewritten, "corruption control")
            accepted = False
        check(accepted == (pos in masked) and changed != linked, "corruption control")
    return dict(start=start, end=start+size, role=role, symbol=re.sub("17h[0-9a-f]{16}E$", "", symbol),
                source_body_sha256=sha(body), target_body_sha256=sha(actual), prediction_sha256=sha(linked),
                comparison=result, relocations=fields, sites=sites), body


def facts(target):
    """GOT slots, the memcpy import, panic locations, and both functions in the closure packet."""
    for slot, dest in SLOTS.items():
        check(target.relative[slot] == dest, f"slot {slot:#x}")
    table, dynsym, names = (target.sections[n] for n in (".rela.dyn", ".dynsym", ".dynstr"))
    imports = [info >> 32 for va, info, _ in struct.iter_unpack(
        "<QQq", target.image[table["offset"]:table["offset"]+table["size"]]) if va == MEMCPY and info & 0xffffffff == 6]
    check(len(imports) == 1, "memcpy slot")
    at = names["offset"]+struct.unpack_from("<I", target.image, dynsym["offset"]+24*imports[0])[0]
    check(target.image[at:at+7] == b"memcpy\0", "memcpy import")
    for va, (path, line, column) in LOCATIONS.items():
        _, length, *place = struct.unpack("<QQII", target.read(".data.rel.ro", va, 24))
        check(length == len(path) and place == [line, column]
              and target.read(".rodata", target.relative[va], length) == path.encode(), f"location {va:#x}")
    packet = json.loads((HERE.parent / "RE-008-node115-consensus-closure/records.json").read_text())
    closure = {int(f["start_va"], 16) for row in packet["files"] for f in row["fdes"]}
    check(closure.issuperset(row[3] for row in FUNCTIONS), "closure packet")
    return dict(got={hex(k): hex(v) for k, v in SLOTS.items()}, imports={hex(MEMCPY): "memcpy"},
                locations={hex(k): f"{p}:{line}:{column}" for k, (p, line, column) in LOCATIONS.items()})


def rebuild(target):
    objects = {name: [Object(blob) for blob in files] for name, files in build().items()}
    records, code = [], b""
    for name, *unit in FUNCTIONS:
        record, body = analyze(target, objects[name], *unit)
        records.append(record | {"source_offset": len(code), "build": name})
        code += body
    return records, code


def main():
    (ROOT / "work").mkdir(exist_ok=True)
    target = Target()
    known = facts(target)
    records, code = rebuild(target)
    check((records, code) == rebuild(target), "two fresh builds")
    result = dict(target_sha256=SHA, vendors=VENDORS, manifest=MANIFEST, builds=BUILDS,
                  source_sha256={p.name: sha(p.read_bytes()) for p in sorted((HERE / "source").iterdir())},
                  **known, records=records)
    for name, text in (("records.json", json.dumps(result, indent=1, sort_keys=True)), ("rebuilt.hex", code.hex())):
        if sys.argv[1:] == ["--write"]:
            (HERE / name).write_text(text+"\n")
        check((HERE / name).read_text() == text+"\n", name)
    for r in records:
        c = r["comparison"]
        print(hex(r["start"]), r["role"], c["bytes"], "bytes,", c["raw_equal_bytes"], "raw,",
              len(r["relocations"]), "edges")
    total = sum(r["end"]-r["start"] for r in records)
    print(f"PASS #115 connection spawner and select, {len(records)} FDEs, {total} bytes, "
          f"{total} corruption controls, two builds")


if __name__ == "__main__":
    main()
