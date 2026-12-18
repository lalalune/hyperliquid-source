"""RE-011 #3922. Compile-only eth_call handler cancellation, Linux x86-64. MIT."""
import argparse
import io
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
sys.path.insert(0, "research/work-items/RE-011-i3922-call-result")
from check_result import (FREE, PANIC, RESUME, SLOTS, byte_progress, check_plt, digest,
                          direct, measure, name, readers, registry, require, rpc, unwind)

BIN, DOC = HERE / "bodies.bin", HERE / "records.json"
FLAGS = """rustc +1.95.0 --edition=2021 --crate-type=bin --crate-name=model -O
-C overflow-checks=yes -C codegen-units=4 -C symbol-mangling-version=v0
-C llvm-args=-inline-threshold=225 -C llvm-args=-inline-cold-callsite-threshold=15
-Clto=thin --emit=obj""".split()
ROOT, INPUT, MAP, BOX, TREE = 0x29ea680, 0x29eba30, 0x29e9670, 0x29e20e0, 0x2444fa0
RUN, TX, ACCOUNT = 0x29f1450, 0x29f27a0, 0x29ef890
POLL, HANDLER, TABLE = 0x2d087e0, 0x2a2a0e0, 0x6445868
UNWRAP = 0x64df830
LOC = {0x642fba8: (600, 48), 0x642fc20: (198, 39)}
PATH = b"/rustc/59807616e1fa2540724bfbac14d7976d7e4a3860/library/alloc/src/collections/btree/navigate.rs"
COMMON = [TX, ACCOUNT, FREE, TREE, FREE, MAP]
LAST = [BOX, RESUME, PANIC, FREE, RESUME]
EDGES = {ROOT: [RUN, *COMMON, RESUME, *LAST], INPUT: [*COMMON, *LAST],
         MAP: [ACCOUNT, FREE], BOX: [TREE, FREE, FREE, RESUME],
         TREE: [FREE]*4 + [0x642fba8, UNWRAP, 0x642fc20, UNWRAP]}
SYMS = {ROOT: "<<model::Server>::call::{closure#0}>", INPUT: "<model::Inputs>",
        MAP: "<model::Map>", BOX: "<core::option::Option<alloc::boxed::Box<model::BlockOverrides>>>",
        TREE: "<alloc::collections::btree::map::IntoIter<u64, [u8; 32]>>::dying_next"}
EXTERNAL = {RUN: "core::ptr::drop_in_place::<model::Run>",
            TX: "core::ptr::drop_in_place::<model::Tx>",
            ACCOUNT: "<model::Account as core::ops::drop::Drop>::drop", RESUME: "_Unwind_Resume"}
GOT = {**SLOTS, UNWRAP: (0x1680c10, "core::option::unwrap_failed")}


def build(mode=None):
    funcs = {}
    with tempfile.TemporaryDirectory(dir="work") as tmp:
        path = Path(tmp)
        (path / "app.rs").write_bytes((HERE / "app.rs").read_bytes())
        extra = ["--cfg", mode] if mode else []
        subprocess.run([*FLAGS, *extra, "app.rs"], cwd=path, check=True)
        for file in sorted(path.glob("*.rcgu.o")):
            data = file.read_bytes()
            obj = unwind.Object(data)
            for f in obj.functions():
                label = name(f[0][0])
                for a, key in SYMS.items():
                    if label == ("" if a == TREE else "core::ptr::drop_in_place::") + key:
                        require(a not in funcs, "duplicate function")
                        funcs[a] = (obj, *f)
    return funcs


def bind(image, funcs, row, code):
    a = row["start"]
    obj, _, sec, pos, _ = funcs[a]
    placed = bytearray(obj.body(sec, pos, len(code))[0])
    for r, dest in zip(row["relocations"], EDGES[a], strict=True):
        off = r["offset"]
        kind, idx, add = obj.relocations(sec)[pos+off]
        text, _, sh, val, _ = obj.syms[idx]
        symbol = obj.text(text)
        target = dest
        require(add == -4, "addend")
        if dest in GOT:
            target = image.relative[dest]
            require(kind == 9 and (target, name(symbol)) == GOT[dest], "GOT")
        elif dest in LOC:
            expect = bytes(8) + struct.pack("<QII", len(PATH), *LOC[dest])
            require(kind == 2 and obj.section(sh)[val:val+24] == expect ==
                    image.read(dest, 24, ".data.rel.ro"), "panic record")
            k, j, delta = obj.relocations(sh)[val]
            _, _, part, base, _ = obj.syms[j]
            target = image.relative[dest]
            require(k == 1 and target == 0x43a956 and
                    obj.section(part)[base+delta:base+delta+len(PATH)] == PATH ==
                    image.read(target, len(PATH), ".rodata"), "navigate path")
            r.update(location=expect.hex(), path=PATH.decode())
            symbol = "panic location"
        else:
            require(kind == 4, "PLT32")
            if sh:
                symbol, = [ns[0] for ns, s, p, n in obj.functions() if (s, p) == (sh, val)]
            if dest in funcs:
                require(symbol in funcs[dest][1], "wrong child")
            else:
                require(name(symbol) == EXTERNAL[dest], "out-of-scope helper")
        r.update(symbol=name(symbol) if dest not in LOC else symbol, reference=dest, destination=target)
        struct.pack_into("<i", placed, off, dest-a-off-4)
    return placed == code


def iterator(func, image, target):
    obj, names, sec, pos, size = func
    code = image.read(TREE, image.fdes[TREE]-TREE, ".text")
    body, fields = obj.body(sec, pos, size)
    want, have = target.frame(TREE), obj.frame(sec, pos)
    require(size == len(code) == want["range"] == 938 and
            unwind.differences(have, want) == ["cfa"] and
            have["cfa"] == want["cfa"] + bytes(4) and
            have["sites"] == want["sites"] and have["filters"] == want["filters"], "tree unwind")
    rels = []
    for x, width in fields:
        k, j, add = obj.relocations(sec)[pos+x]
        require(width == 4 and k in (2, 9) and add == -4, "tree field")
        rels.append(dict(offset=x, kind=k, addend=add))
    stats = byte_progress.compare(body, code, rels)
    require(stats["relocation_qualified"], "iterator")
    return dict(start=TREE, end=TREE+size, symbol=name(names[0]), fde=want["fde"],
                cie=want["cie_va"], lsda=want["lsda_va"], sites=want["sites"],
                cfa_target=want["cfa"].hex(), cfa_source=have["cfa"].hex(),
                source_body_sha256=digest(body), target_body_sha256=digest(code),
                relocations=rels, **stats), body, code


def route(image, f):
    read, frames, ptr, routes = rpc.target()
    route = rpc.trace(read, frames, ptr, routes["eth_call"], 0x2d090a2)
    require(route == dict(poll=POLL, lea=0x2d090a2, table=TABLE, size=2224, align=16,
                          drop=ROOT, handler=HANDLER), "handler route")
    o, _, sec, pos, _ = f
    # Find the source table by the exact drop relocation, before comparing layout.
    tables = []
    for i in range(len(o.sh)):
        k, j, d = o.relocations(i).get(0, (0, 0, 0))
        if k == 1 and not d and o.syms[j][2:4] == (sec, pos):
            tables.append(i)
    i, = tables
    table = o.section(i)
    require(table == struct.pack("<QQQQ", 0, 2224, 16, 0) ==
            image.read(TABLE, 32, ".data.rel.ro") and set(o.relocations(i)) == {0, 24}, "frame ABI")
    k, j, d = o.relocations(i)[24]
    _, _, sh, val, _ = o.syms[j]
    poll, = [(name(ns[0]), n) for ns, s, p, n in o.functions() if (s, p) == (sh, val)]
    require((k, d, poll[0]) == (1, 0, "<model::Server>::call::{closure#0}"), "poll slot")
    route.update(table_hex=table.hex(), source_poll=poll, target_poll_size=image.fdes[HANDLER]-HANDLER)
    refs = [(POLL, ROOT, 1), (POLL, 0x1d74100, 1), (HANDLER, RUN, 2),
            (HANDLER, INPUT, 2), (HANDLER, MAP, 3), (RUN, INPUT, 2),
            (0x29f5440, INPUT, 2), (0x29eadd0, MAP, 1)]
    calls = [dict(caller=a, dest=b, sites=direct(image, a, b, n)) for a, b, n in refs]
    tail = 0x29f14b8
    require(RUN < tail < image.fdes[RUN]-4 and
            read(tail, 5) == b"\xe9"+struct.pack("<i", INPUT-tail-5), "initial input")
    calls.append(dict(caller=RUN, dest=INPUT, sites=[tail], tail=True))
    return route, calls


def compare(image, target):
    funcs = build()
    vt, calls = route(image, funcs[ROOT])
    rows, blob = [], bytearray()
    for a in EDGES:
        f = funcs[a]
        obj, ns, sec, pos, size = f
        row, body, code = iterator(f, image, target) if a == TREE else measure(f, a, image, target)
        require(bind(image, funcs, row, code), "placement")
        row["placed_sha256"] = digest(code)
        if row["sites"]:
            elf = rpc.ELFFile(io.BytesIO(obj.data))
            lsda = elf.get_section_by_name(".gcc_except_table."+ns[0]).data()
            require(lsda == image.read(row["lsda"], len(lsda), ".gcc_except_table"), "LSDA")
            row["lsda_hex"] = lsda.hex()
        fields = row["relocations"]
        require(not byte_progress.compare(body, code, fields[1:])["relocation_qualified"], "missing field")
        for field in fields:
            off = field["offset"]
            require(body[off:off+4] == bytes(4), "RELA placeholder")
            bad = bytearray(code)
            bad[off] ^= 1
            require(byte_progress.compare(body, bad, fields)["relocation_qualified"] and
                    not bind(image, funcs, row, bad), "masked redirect")
        if a in (ROOT, INPUT, MAP):
            row["source_offset"] = len(blob)
            blob.extend(body)
        rows.append(row)
    return dict(target_sha256=readers.SHA, source_sha256=digest((HERE/"app.rs").read_bytes()),
                route=vt, calls=calls, resume=check_plt(image), records=rows[:3],
                witnesses=rows[3:]), bytes(blob)


def controls(image):
    tests = {}
    for mode, expected in [("smaller", (597, 185)), ("wide", (597, 322)), ("borrowed", (581, None))]:
        o, _, sec, pos, size = build(mode)[ROOT]
        b, fields = o.body(sec, pos, size)
        code = image.read(ROOT, image.fdes[ROOT]-ROOT, ".text")
        diffs = []
        if size == len(code):
            masked = {k for x, w in fields for k in range(x, x+w)}
            diffs = [i for i in range(size) if i not in masked and b[i] != code[i]]
        require((size, diffs[0] if diffs else None) == expected, "negative "+mode)
        tests[mode] = dict(size=size, sha256=digest(b), differences=diffs)
    return tests


def register(rows):
    source, proof = [str(p.relative_to(Path.cwd())) for p in (BIN, DOC)]
    windows = []
    existing = registry.load()["windows"]
    for i, row in enumerate(rows):
        a = row["start"]
        ident = f"node115-i3922-call-cancel-{a:x}"
        for w in existing:
            if w["target"] == "node115" and w["start"] < row["end"] and a < w["end"]:
                require(w["id"] == ident and w["source"]["body_sha256"] == row["source_body_sha256"],
                        f"overlap {w['id']}")
        label = {ROOT: "eth_call handler future", INPUT: "eth_call saved inputs",
                 MAP: "Optional state override map"}[a]
        window = dict(id=ident, component="evm-rpc", target="node115", start=a, end=row["end"],
                      label=f"{label} drop ({a:#x})", target_body_sha256=row["target_body_sha256"],
                      source=dict(path=source, encoding="binary", offset=row["source_offset"],
                                  body_sha256=row["source_body_sha256"]),
                      source_kind="Rust ThinLTO drop glue, unplaced compiler object",
                      boundary_basis="Whole #115 FDE, CFA, LSDA and direct callers in cancel.py",
                      evidence=proof, relocations=dict(path=proof, pointer=["records", i, "relocations"]))
        if a != ROOT:
            window["dependency"] = "vendored-crates"
        windows.append(window)
    registry.upsert_windows(windows, shard="research/byte-windows/fp-evm-rpc.json",
                            evidence={p: digest(Path(p).read_bytes()) for p in (source, proof)})


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true")
    parser.add_argument("--register", action="store_true")
    args = parser.parse_args()
    print("RE-011 #3922 node #115", readers.SHA, *FLAGS, "app.rs")
    image, target = readers.Image(), unwind.load_target()
    doc, body = compare(image, target)
    require((doc, body) == compare(image, target), "build drift")
    doc["controls"] = controls(image)
    data = (json.dumps(doc, indent=2, sort_keys=True)+"\n").encode()
    if args.write:
        DOC.write_bytes(data)
        BIN.write_bytes(body)
    require(DOC.read_bytes() == data and BIN.read_bytes() == body, "packet drift")
    for c in doc["calls"]:
        print(hex(c["caller"]), "tail" if c.get("tail") else "call",
              hex(c["dest"]), *map(hex, c["sites"]))
    print("start end bytes raw non-reloc fields LSDA-rows source-sha256")
    for r in [*doc["records"], *doc["witnesses"]]:
        print(hex(r["start"]), hex(r["end"]), r["bytes"], r["raw_equal_bytes"],
              r["equal_non_relocation_bytes"], len(r["relocations"]), len(r["sites"] or []),
              r["source_body_sha256"])
    print("placement agrees for", len(EDGES), "functions", doc["resume"])
    print("iterator CFA has four additional zero bytes")
    print("handler vtable", hex(TABLE), "size", doc["route"]["size"], "align", doc["route"]["align"],
          "unmatched poll", hex(HANDLER), doc["route"]["source_poll"][1], doc["route"]["target_poll_size"])
    for mode, r in doc["controls"].items():
        print(mode, r["size"], r["differences"])
    print("two builds equal, corruption controls rejected")
    if args.register:
        register(doc["records"])
