"""RE-012 #3921. Position scan bounds collector and its key iterator on Linux node #115."""
import argparse
import io
import json
from pathlib import Path
import runpy
import struct

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
p = runpy.run_path(str(HERE.parent / "RE-012-info-borrow-lend-rows-115/census.py"))
base, margin, q, relocs, resolve, sha, require = (
    p[k] for k in ("base", "prior", "q", "relocs", "resolve", "sha", "require"))
WINDOW_PREFIX = "node115-info-position-bounds-"
ROWS, NTH, NEXT = 0x2EE49A0, 0x2F12BF0, 0x2F07550
ROOTS = {ROWS: "Collect adjacent bounds and borrowed inputs for the position scan",
         NTH: "Advance the position upper-bound key iterator"}
STEP = ("4next17", 4, NEXT)
SKIP = ("3nth17", 4, NTH)
ALLOC, ERROR, FREE, RESUME, COPY, GROW, PANIC = (
    margin[k] for k in ("ALLOC", "ERROR", "FREE", "RESUME", "COPY", "GROW", "PANIC"))
PLAN = {
    ROWS: (2883, "SpecFromIterNested", [STEP, STEP, SKIP, ERROR, ALLOC, COPY, SKIP, GROW,
                                       *PANIC[:2], *PANIC, ERROR, FREE, RESUME]),
    NTH: (285, SKIP[0], [STEP, STEP]),
    **{a: margin["PLAN"][a] for a in (NEXT, GROW[2], 0x2EF3680)},
}


def trace(node):
    sites = {}
    for va, checks in [
        (0x2F063F0, [
            (0x1B9, "mov", "qword ptr [rsp + 0x140], 1"),
            (0x1C5, "mov", "qword ptr [rsp + 0x148], 0"),
            (0x1D9, "lea", "rsi, [rsp + 0xb0]"), (0x1E1, "call", hex(ROWS)),
            (0x393, "mov", "rax, qword ptr [rbx + 0x10]"),
            (0x397, "mov", "rbp, qword ptr [rbx + 0x18]"),
        ]),
        (ROWS, [
            (0x4B, "lea", "rdx, [rax + 0x28]"), (0x52, "lea", "rdx, [rax + 8]"),
            (0xAA, "mov", "rsi, qword ptr [r15 + 0x90]"), (0x11B, "call", hex(NTH)),
            (0x12D, "mov", "rcx, qword ptr [r15 + 0x98]"),
            (0x141, "mov", "qword ptr [r15 + 0x98], 2"),
            (0x160, "mov", "qword ptr [r14], 0"), (0x167, "mov", "qword ptr [r14 + 8], 8"),
            (0x16F, "mov", "qword ptr [r14 + 0x10], 0"),
            (0x323, "mov", "qword ptr [rax], r13"), (0x326, "mov", "qword ptr [rax + 8], r14"),
            (0x332, "mov", "qword ptr [rbp + 0x10], rax"), (0x33E, "mov", "qword ptr [rbp + 0x18], rax"),
            (0x35A, "mov", "edx, 0xb8"), (0x373, "shl", "rax, 5"), (0x8AD, "call", hex(NTH)),
        ]),
        (NTH, [
            (0x30, "add", "rax, 0x28"), (0x73, "call", hex(NEXT)),
            (0xF7, "lea", "rax, [rbx + 0x28]"), (0x104, "call", hex(NEXT)),
            (0x10E, "xor", "ebx, ebx"), (0x110, "mov", "rax, rbx"),
        ]),
    ]:
        ins = {i.address-va: i for i in node.instructions(va)}
        for off, op, args in checks:
            i = ins[off]
            require((i.mnemonic, i.op_str) == (op, args), hex(i.address))
            sites[hex(i.address)] = [hex(va), i.bytes.hex(), op, args]
    return dict(caller=node.frame(0x2F063F0), sites=sites)


def data(node, obj, rows):
    slots = {0x64DF830: 0x1680C10, **dict.fromkeys(margin["LOCS"], 0x43A956)}
    dyn = ELFFile(io.BytesIO(node.data)).get_section_by_name(".rela.dyn")
    require(sorted((a, k, v) for a, k, v in struct.iter_unpack("<QQq", dyn.data()) if a in slots)
            == sorted((a, 8, v) for a, v in slots.items()), "panic slots")
    evidence = {}
    for va in [ROWS, NEXT]:
        elf, sec = resolve(obj, rows[va]["symbol"])
        for (_, k, sym, _, ref), (_, _, addr) in zip(relocs(elf, sec.name), PLAN[va][2], strict=True):
            if k != 2:
                continue
            if isinstance(ref["st_shndx"], int):
                e, loc = elf, elf.get_section(ref["st_shndx"])
            else:
                e, loc = resolve(obj, sym, elf)
            require(loc.data() == node.read(addr, 24, ".data.rel.ro") ==
                    struct.pack("<QQII", 0, 95, *margin["LOCS"][addr]), "location")
            (off, kind, _, add, path), = relocs(e, loc.name)
            require((off, kind, add, path["st_value"]) == (0, 1, 0, 0), "path field")
            text = e.get_section(path["st_shndx"]).data()[:95]
            require(text == node.read(slots[addr], 95, ".rodata") and
                    text.endswith(b"btree/navigate.rs"), "B-tree source")
            evidence[hex(addr)] = [loc.data().hex(), text.decode()]
    return dict(slots=slots, locations=evidence, runtime=base["bindings"](node))


def sequence(obj):
    elf, sec = resolve(obj, "project")
    edge, = [r for r in relocs(elf, sec.name) if "SpecFromIter" in r[2]]
    require(edge[1] == 4 and edge[3] == -4, "adapter")
    return edge[2]


def census(build):
    node = q["Image"](q["NODE"])
    obj = p["objects"](build / "rows")
    alt = p["objects"](build / "pairs")
    rows, names = {}, {ROWS: sequence(obj)}
    for va, plan in PLAN.items():
        sym = names[va]
        require(plan[1] in sym, "unexpected symbol")
        row = base["compare"](node, *resolve(obj, sym), va, plan)
        rows[va] = dict(row, symbol=sym)
        for f in row["fields"]:
            dest = int(f["dest"], 16)
            if dest in PLAN:
                require(names.setdefault(dest, f["symbol"]) == f["symbol"], "split helper")
    links = data(node, obj, rows)
    controls, records, blob = {}, [], bytearray()
    control = sequence(alt)
    for va, label in ROOTS.items():
        row = rows.pop(va)
        raw = bytes.fromhex(row["raw"])
        mask = {f["offset"]+j for f in row["fields"] for j in range(4)}
        spans = [a for a, f in node.frames.items() if len(f) == 1 and f[0]["end"]-a == len(raw)]
        matches = [a for a in spans if all(i in mask or x == y for i, (x, y) in
                                          enumerate(zip(node.code(a), raw, strict=True)))]
        require(matches == [va], "unexpected match set")
        e, sec = resolve(alt, control)
        refs = list(relocs(e, sec.name))
        other = sec.data()
        controls[hex(va)] = dict(symbol=control, raw=other.hex(), references=[r[:4] for r in refs])
        if va == ROWS:
            require(len(other) == 2920, "pair control")
            control, = {s for _, k, s, _, _ in refs if k == 4 and SKIP[0] in s}
        else:
            fields = mask | {off+j for off, *_ in refs for j in range(4)}
            diff = [i for i, (x, y) in enumerate(zip(raw, other, strict=True)) if x != y and i not in fields]
            require(len(diff) == 136, "key control")
            controls[hex(va)]["non_field_differences"] = diff
        print(hex(va), "unique of", len(spans), "same-size single-start FDEs, control", len(other))
        row.update(start=va, end=va+len(raw), label=label, source_offset=len(blob),
                   source_body_sha256=row.pop("raw_sha256"), relocations=row.pop("fields"),
                   examined=len(spans), matches=matches)
        records.append(row)
        blob.extend(raw)
    deps = ROOT / "src/node115-risk-question-entry"
    files = [deps / "Cargo.toml", deps / "Cargo.lock", HERE / "rows.rs", HERE / "build.sh",
             HERE.parent / "RE-012-info-margin-rows-115/top.rs"]
    doc = dict(target_sha256=q["SHA"], records=records, helpers=rows, controls=controls,
               trace=trace(node), data=links, sources={str(p.relative_to(ROOT)): sha(p.read_bytes()) for p in files})
    return (json.dumps(doc, indent=2, sort_keys=True) + "\n").encode(), bytes(blob)


def build_delta(records, bodies_sha, census_sha):
    path = HERE.relative_to(ROOT).as_posix()
    evidence, source = path + "/census.json", path + "/bodies.bin"
    windows = []
    for i, row in enumerate(records):
        va = row["start"]
        require(va == list(ROOTS)[i], "unexpected registration")
        windows.append(dict(id=WINDOW_PREFIX + format(va, "x"), component="info-api",
                            label=ROOTS[va], target="node115", start=va, end=row["end"],
                            target_body_sha256=row["target_sha256"], evidence=evidence,
                            dependency="rust-alloc" if va == ROWS else "rust-core",
                            source_kind="Rust position scan Vec collector" if va == ROWS else "Rust Iterator::nth on keys",
                            boundary_basis="Full #115 FDE, position scan call path, rustc 1.95.0 symbol, CFI and LSDA",
                            source=dict(path=source, encoding="binary", offset=row["source_offset"],
                                        body_sha256=row["source_body_sha256"]),
                            relocations=dict(path=evidence, pointer=["records", i, "relocations"])))
    require(len(windows) == len(ROOTS), "missing registration")
    return dict(windows=windows, evidence_sha256={source: bodies_sha, evidence: census_sha})


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("build", type=Path)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    report, bodies = census(args.build)
    for name, data in [("census.json", report), ("bodies.bin", bodies)]:
        if args.write:
            (HERE / name).write_bytes(data)
        require((HERE / name).read_bytes() == data, "replay drift " + name)
        print(name, sha(data))
