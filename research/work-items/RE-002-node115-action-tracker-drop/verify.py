"""Compare a Rust nested map destructor with the node #115 ELF. Run at repository root."""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import tempfile

sys.dont_write_bytecode = True
sys.path.insert(0, "tools")
from unwind_compare_115 import Object, cause, load_target, require, same_code

HERE = Path(__file__).resolve().parent
VA, SIZE = 0x38FB430, 520
CALLER, CALLS = 0x393E830, [0x393E886, 0x393E8B0]
TRIPLE = "x86_64-unknown-linux-gnu"
PLT, PLT_SLOT = 0x63F0A50, 0x64EE178
ALLOC = 0x64DF4A0
# Compiled symbol fragment, observed destination, object RELA offsets.
GROUPS = [
    ("_rjem_sdallocx", ALLOC, (32, 255, 357, 479)),
    ("btree..map..IntoIter", 0x3940590, (176,)),
    ("app..KeyState", 0x45305C0, (213, 224, 448)),
    ("10dying_next", 0x3905690, (407,)),
    ("16panic_in_cleanup", 0x64DF4C0, (487, 516)),
    ("drop_in_place$LT$app..Stakes", 0x38FB0F0, (502,)),
    ("_Unwind_Resume", PLT, (510,)),
]
SLOTS = {ALLOC: 0x635DE30, 0x64DF4C0: 0x1680CAB}
SITES = {p: (9 if addr in SLOTS else 4, sym, addr) for sym, addr, group in GROUPS for p in group}
FIELDS = tuple((p, 4) for p in sorted(SITES))
# Link the external destinations to existing independent registrations.
REGISTRY = {
    "dep-native-libraries-02": {0x635DE30: "node115-native-w3-tls-0320"},
    "dep-rust-core-01": {0x1680CAB: "node115-std-1680cab"},
    "dep-rust-core-02": {0x45305C0: "node115-seven-cleanup-45305c0",
                         0x38FB0F0: "node115-w20-unattributed-b-38fb0f0"},
    "dep-rust-alloc-02": {0x3905690: "node115-w20-sysroot-mono-3905690",
                          0x393E830: "node115-alt-vote-maps-393e830"},
    "harness-rematch-05": {0x3940590: "node115-harness-rematch-05-3940590"},
}


def pc32(body, p, va=VA):
    return va + p + 4 + struct.unpack_from("<i", body, p)[0]


def rela(t, name):
    section = t.secs[name]
    start = section["offset"]
    return struct.iter_unpack("<QQq", t.data[start:start+section["size"]])


def context(t):
    require(t.fdes[VA]["end"] == VA + SIZE, "target extent")
    code = t.body(CALLER, 166)
    for call in CALLS:
        p = call - CALLER
        require(code[p] == 0xE8 and pc32(code, p+1, CALLER) == VA, "parent call")
    actual = {p: (info, add) for p, info, add in rela(t, ".rela.dyn") if p in SLOTS}
    require(actual == {p: (8, addr) for p, addr in SLOTS.items()}, "relative rows")
    off = t._offset(".plt", PLT)
    thunk = t.data[off:off+6]
    require(thunk[:2] == b"\xff%" and pc32(thunk, 2, PLT) == PLT_SLOT, "unwind PLT")
    syms = list(t._symtab(".dynsym", ".dynstr"))
    row, = [(syms[info >> 32][0], info & 0xffffffff, add)
            for p, info, add in rela(t, ".rela.plt") if p == PLT_SLOT]
    require(row == ("_Unwind_Resume", 7, 0), "PLT jump slot")
    for shard, bindings in REGISTRY.items():
        path = Path("research/byte-windows") / (shard + ".json")
        rows = {r["id"]: r for r in json.loads(path.read_bytes())["windows"]}
        for addr, ident in bindings.items():
            w = rows[ident]
            require(w["start"] == addr and w["target"] == "node115", "registered address")
            require(t.fdes[addr]["end"] == w["end"], "registered extent")
            digest = sha256(t.body(addr, w["end"]-addr)).hexdigest()
            require(w["target_body_sha256"] == digest, "callee digest")


def functions(paths):
    result = {}
    for path in paths:
        obj = Object(path.read_bytes())
        for names, sec, off, n in obj.functions():
            for name in names:
                result[name] = obj, sec, off, n
    return result


def build(root, t, control=""):
    for name in ("alloc.rs", "main.rs"):
        shutil.copyfile(HERE / name, root / name)

    cmd = ["rustc", "+1.95.0", "--target", TRIPLE, "--edition=2021", "-Copt-level=3",
           "-Coverflow-checks=yes", "-Csave-temps", "-Clinker=/usr/bin/true",
           "--crate-name=app", "--emit=obj", "-Ccodegen-units=16", "-Clto=thin", "main.rs"]
    if control:
        cmd += ["--cfg", control]
    subprocess.run(cmd, cwd=root, check=True)
    items = functions(root.glob("app.app.*.rcgu.o"))
    (obj, sec, start, size), = [entry for symbol, entry in items.items()
                                if "drop_in_place$LT$app..ActionTracker$GT$" in symbol]
    body, fields = obj.body(sec, start, size)
    if control:
        require(not same_code(body, fields, t.body(VA, SIZE)), "negative build matched")
        print("NEGATIVE", control, size, "bytes, rejected")
        return
    require((size, start, fields) == (SIZE, 0, FIELDS), "whole STT_FUNC and all RELA positions")
    rows = obj.relocations(sec)
    symbols = {}
    for frag, address, group in GROUPS:
        sym, = {rows[p][1] for p in group}
        name = obj.symbol(sym)
        require(frag in name and name not in symbols.values(), "unique destination per symbol")
        symbols[address] = name
        for p in group:
            require(rows[p] == (SITES[p][0], sym, -4), f"RELA at {p}")
    frame = obj.frame(sec, start)
    require(cause(frame, t.frame(VA)) == "equal", "unwind")
    require(cause(dict(frame, range=SIZE-1), t.frame(VA)) == "range", "frame control")
    print("Unwind equal including LSDA, shortened frame rejected")
    for p in (176, 213, 407, 502):
        _, _, dest = SITES[p]
        helper, section, off, n = items[symbols[dest]]
        hb, hf = helper.body(section, off, n)
        extent = t.fdes[dest]["end"] - dest
        match = same_code(hb, hf, t.body(dest, extent))
        if p != 407:
            require(match and cause(helper.frame(section, off), t.frame(dest)) == "equal",
                    f"helper {dest:#x}")
        print(f"Helper {dest:#x}, object {n}, node {extent}, fixed match {match}, excluded")
    return body


def evidence(t, body):
    target = t.body(VA, SIZE)
    require(same_code(body, FIELDS, target), "fixed bytes")
    rows = []
    placed = bytearray(body)
    for p, width in FIELDS:
        kind, sym, dst = SITES[p]
        require(body[p:p+width] == bytes(width), "original field")
        disp = dst - 4 - (VA+p)
        struct.pack_into("<i", placed, p, disp)
        rows.append(dict(offset=p, width=width, kind=kind, addend=-4, symbol=sym,
                         target_va=dst, resolved_va=SLOTS.get(dst, dst), displacement=disp))
    require(placed == target, "observed RELA placement")
    frame = t.frame(VA)
    record = dict(start=VA, end=VA+SIZE, bytes=SIZE, source_offset=0, source_length=SIZE,
                  source_body_sha256=sha256(placed).hexdigest(), target_body_sha256=sha256(target).hexdigest(),
                  unlinked_sha256=sha256(body).hexdigest(), raw_equal_bytes=SIZE,
                  unlinked_raw_equal_bytes=sum(x == y for x, y in zip(body, target)),
                  non_relocation_bytes=SIZE-4*len(rows), relocations=rows, callers=CALLS,
                  cie=frame["cie"].hex(), cfa=frame["cfa"].hex(), lsda=frame["lsda"].hex(),
                  personality=frame["personality"], sites=frame["sites"])
    return bytes(placed), json.dumps(dict(rustc="1.95.0", target=TRIPLE, records=[record]), indent=2) + "\n"


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--write", action="store_true")
    ap.add_argument("--rebuild", action="store_true")
    opts = ap.parse_args()
    t = load_target()
    context(t)
    obj, code, record = [HERE / name for name in ("bodies.bin", "placed.bin", "records.json")]
    if opts.write or opts.rebuild:
        for control in ("", "", "ordinary", "wide_key"):
            with tempfile.TemporaryDirectory() as tmp:
                body = build(Path(tmp), t, control)
            if control:
                continue
            placed, doc = evidence(t, body)
            if opts.write:
                obj.write_bytes(body)
                code.write_bytes(placed)
                record.write_text(doc)
                opts.write = False
            require((body, placed, doc) == (obj.read_bytes(), code.read_bytes(), record.read_text()), "rebuild")
            print("Offline build matches the saved record")
    body = obj.read_bytes()
    require(evidence(t, body) == (code.read_bytes(), record.read_text()), "evidence")
    target = t.body(VA, SIZE)
    covered = {p + i for p, width in FIELDS for i in range(width)}
    for p in set(range(SIZE)) - covered:
        changed = bytearray(body)
        changed[p] ^= 1
        require(not same_code(changed, FIELDS, target), "fixed byte mutation")
    for p in SITES:
        changed = bytearray(target)
        changed[p] ^= 1
        require(pc32(changed, p) != SITES[p][2], "changed displacement")
    print("520/520 placed, 468 code mutations and 13 changed displacements rejected")


if __name__ == "__main__":
    main()
