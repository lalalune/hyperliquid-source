"""Check the two-slice VecDeque destructor against node #115 from the repository root."""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

sys.dont_write_bytecode = True
sys.path.insert(0, "tools")
from unwind_compare_115 import Object, cause, load_target, require, same_code

HERE = Path(__file__).resolve().parent
VA, SIZE = 0x2501790, 759
SLOT, FREE = 0x64DF4A0, 0x635DE30
FIELDS = ((143, 4), (470, 4))
CALLS = ((0x2BDE720, 2794, 0x2BDF059, 0x2BDF073),
         (0x2C91130, 105, 0x2C91144, 0x2C91160))
TRIPLE = "x86_64-unknown-linux-gnu"


def pc32(code, base, p):
    return base + p + 4 + struct.unpack_from("<i", code, p)[0]


def context(t, code):
    require(t.fdes[VA]["end"] == VA + SIZE, "complete FDE")
    require(t.slots[SLOT] == hex(FREE) and t.fdes[FREE]["end"] == FREE + 165, "sdallocx GOT")
    for p, _ in FIELDS:
        require(code[p-3:p] == bytes.fromhex("4c8b35") and pc32(code, VA, p) == SLOT, "r14 slot")
    for base, size, call, free in CALLS:
        require(t.fdes[base]["end"] == base + size, "caller extent")
        body = t.body(base, size)
        i, j = call - base, free - base
        require(body[i] == 0xE8 and pc32(body, base, i+1) == VA, "direct call")
        require(bytes.fromhex("48c1e60531d2") in body[i+5:j], "outer array size")
        require(body[j:j+2] in (b"\xff\x15", b"\xff\x25") and pc32(body, base, j+2) == SLOT,
                "separate outer free")


TREE, NEXT = 0x24842D0, 0x2441210
SIZES = {VA: SIZE, TREE: 379}
NAMES = {VA: "bodies.bin", TREE: "tree.bin"}
SYMBOLS = {SLOT: (9, "_rjem_sdallocx"), NEXT: (4, "10dying_next")}
SITES = {VA: {143: SLOT, 470: SLOT}, TREE: {28: NEXT, 59: SLOT, 91: NEXT}}


def bindings(t):
    for name, ident, address, size, symbol in [
        ("dep-native-libraries-02", "node115-native-w3-tls-0320", FREE, 165, "_rjem_sdallocx"),
        ("dep-rust-alloc-01", "node115-rust-vendor-w5-rust-alloc-2441210", NEXT, 938, "10dying_next"),
    ]:
        path = Path("research/byte-windows") / (name + ".json")
        row, = [r for r in json.loads(path.read_bytes())["windows"] if r["id"] == ident]
        require(row["target"] == "node115" and symbol in row["label"], "destination identity")
        require((row["start"], row["end"]) == (address, address + size), "registered range")
        require(row["target_body_sha256"] == sha256(t.body(address, size)).hexdigest(), "destination digest")
    rel = t.secs[".rela.dyn"]
    data = t.data[rel["offset"]:rel["offset"] + rel["size"]]
    slot, = [(info, add) for p, info, add in struct.iter_unpack("<QQq", data) if p == SLOT]
    require(slot == (8, FREE), "R_X86_64_RELATIVE for sdallocx")
    context(t, t.body(VA, SIZE))
    caller = t.body(0x2C91130, 105)
    require(caller[59] == 0xE9 and pc32(caller, 0x2C91130, 60) == TREE, "sibling arm")


def build(root, t, va, control=""):
    src = (HERE / "main.rs").read_text(encoding="utf-8")
    if va == TREE:
        marker = "type Queue = std::collections::VecDeque<Batch>;"
        require(src.count(marker) == 1, "stand-in type")
        src = src.replace(marker, "type Queue = std::collections::btree_map::IntoIter<u64, Vec<Row>>;")
    (root / "main.rs").write_text(src, encoding="utf-8")
    cmd = ["rustc", "+1.95.0", "--target", TRIPLE, "--edition=2021", "--crate-name=app",
           "-Copt-level=3", "-Coverflow-checks=yes", "-Ccodegen-units=16", "-Clto=thin",
           "-Cllvm-args=-import-instr-limit=180", "-Csave-temps", "-Clinker=/usr/bin/true",
           "--emit=obj", "main.rs"]
    if control:
        cmd += ["--cfg", control]
    subprocess.run(cmd, cwd=root, check=True)
    found = []
    symbol = "vec_deque..VecDeque" if va == VA else "btree..map..IntoIter"
    for path in root.glob("app.app.*.rcgu.o"):
        obj = Object(path.read_bytes())
        for names, sec, start, size in obj.functions():
            if any(symbol in n and "ops..drop..Drop$GT$4drop17h" in n and "DropGuard" not in n for n in names):
                found.append((obj, sec, start, size))
    (obj, sec, start, size), = found
    body, fields = obj.body(sec, start, size)
    node = t.body(va, SIZES[va])
    if control:
        require(not same_code(body, fields, node), "negative build matched")
        print("NEGATIVE", control, size, "bytes, rejected")
        return
    expected = tuple((p, 4) for p in SITES[va])
    require((start, size, fields) == (0, SIZES[va], expected), "complete function and fields")
    require(same_code(body, fields, node), "fixed bytes")
    rows = obj.relocations(sec)
    for dest in set(SITES[va].values()):
        kind, fragment = SYMBOLS[dest]
        sym, = {rows[p][1] for p, target in SITES[va].items() if target == dest}
        require(fragment in obj.symbol(sym), "symbol identity")
        for p, target in SITES[va].items():
            if dest == target:
                require(rows[p] == (kind, sym, -4), "object RELA")
        if dest == NEXT:
            entry, = [(s, off, n) for names, s, off, n in obj.functions() if obj.symbol(sym) in names]
            code, rels = obj.body(*entry)
            match = same_code(code, rels, t.body(NEXT, 938))
            print(f"dying_next object {len(code)} bytes, fixed match {match}, excluded")
    frame = obj.frame(sec, start)
    require(cause(frame, t.frame(va)) == "equal", "unwind")
    require(cause(dict(frame, range=size - 1), t.frame(va)) == "range", "short frame")
    print(f"Unwind equal at {va:#x}, shorter range rejected, unique symbols")
    return body


def place(body, va):
    result = bytearray(body)
    rels = []
    for p, dst in SITES[va].items():
        kind, symbol = SYMBOLS[dst]
        require(body[p:p+4] == bytes(4), "unplaced field")
        disp = dst - 4 - (va + p)
        struct.pack_into("<i", result, p, disp)
        rels.append(dict(offset=p, width=4, kind=kind, addend=-4, symbol=symbol,
                         target_va=dst, resolved_va=FREE if dst == SLOT else dst, displacement=disp))
    return bytes(result), rels


def evidence(t, raw):
    records = []
    placed = bytearray()
    for va, size in SIZES.items():
        body = raw[va]
        require(t.fdes[va]["end"] == va + size and len(body) == size, "FDE and source length")
        node = t.body(va, size)
        result, rels = place(body, va)
        require(result == node, "observed placement")
        frame = t.frame(va)
        require(frame["lsda"] is None, "no LSDA")
        fields = tuple((p, 4) for p in SITES[va])
        require(same_code(body, fields, node), "fixed bytes")
        records.append(dict(start=va, end=va + size, bytes=size, source_offset=len(placed),
                            source_length=size, source_body_sha256=sha256(result).hexdigest(),
                            target_body_sha256=sha256(node).hexdigest(), raw_equal_bytes=size,
                            unlinked_path=NAMES[va], unlinked_sha256=sha256(body).hexdigest(),
                            unlinked_raw_equal_bytes=sum(x == y for x, y in zip(body, node)),
                            non_relocation_bytes=size - len(rels) * 4, relocations=rels,
                            callers=[c[2] for c in CALLS] if va == VA else [0x2C9116B],
                            cie=frame["cie"].hex(), cfa=frame["cfa"].hex(), lsda=None,
                            registration=va == VA))
        placed += result
    return bytes(placed), dict(rustc="1.95.0", target=TRIPLE, records=records)


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--write", action="store_true")
    ap.add_argument("--rebuild", action="store_true")
    opts = ap.parse_args()
    t = load_target()
    bindings(t)
    code, json_path = HERE / "placed.bin", HERE / "records.json"
    if opts.write or opts.rebuild:
        for _ in range(2):
            raw = {}
            for va in SIZES:
                with tempfile.TemporaryDirectory() as tmp:
                    raw[va] = build(Path(tmp), t, va)
            placed, doc = evidence(t, raw)
            if opts.write:
                for va in SIZES:
                    (HERE / NAMES[va]).write_bytes(raw[va])
                code.write_bytes(placed)
                json_path.write_text(json.dumps(doc, indent=2) + "\n", encoding="utf-8")
                opts.write = False
            require(placed == code.read_bytes() and doc == json.loads(json_path.read_bytes()), "rebuild")
            require(all(raw[va] == (HERE / NAMES[va]).read_bytes() for va in SIZES), "objects")
            print("Offline build matches the saved record")
        for control in ("wrong_option", "wrong_width"):
            with tempfile.TemporaryDirectory() as tmp:
                build(Path(tmp), t, VA, control)
    raw = {va: (HERE / name).read_bytes() for va, name in NAMES.items()}
    placed, doc = evidence(t, raw)
    require(placed == code.read_bytes() and doc == json.loads(json_path.read_bytes()), "record")
    for va, size in SIZES.items():
        node = t.body(va, size)
        fields = tuple((p, 4) for p in SITES[va])
        covered = {p+i for p in SITES[va] for i in range(4)}
        for p in set(range(size)) - covered:
            changed = bytearray(raw[va])
            changed[p] ^= 1
            require(not same_code(changed, fields, node), "bit control")
        for p, dst in SITES[va].items():
            require(pc32(node, va, p) == dst, "field binding")
            changed = bytearray(node)
            changed[p] ^= 1
            require(pc32(changed, va, p) != dst, "wrong destination")
        print(f"{va:#x} {size}/{size} placed, {size-len(covered)} code mutations and {len(fields)} changed displacements rejected")
    for p, expected in ((0xE4, 0x7E), (0x121, 0x8E)):
        require(raw[TREE][p] == expected, "signed branch")
        changed = bytearray(raw[TREE])
        changed[p] ^= 0x0A
        tree_fields = tuple((off, 4) for off in SITES[TREE])
        require(not same_code(changed, tree_fields, t.body(TREE, 379)), "equality-branch control")
    print("Both callers verified, both equality-branch controls rejected")


if __name__ == "__main__":
    main()
