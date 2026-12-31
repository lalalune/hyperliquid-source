"""RE-012 #3921. Owner lookup and conversion filter on Linux node #115."""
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
WINDOW_PREFIX = "node115-info-address-filter-"
ROWS, NEXT = 0x2EE5E70, 0x2F07760
ROOTS = {ROWS: "Collect converted address rows after owner lookup"}
STEP = ("4next17", 4, NEXT)
GET = ("3get17", 4, 0x2EEAE10)
CONVERT = ("convert", 9, 0x64E8B50)
DROP = ("drop_in_place$LT$rows..Output", 4, 0x2EE7F30)
VECTOR = ("drop_in_place$LT$alloc..vec..Vec", 4, 0x2EE9260)
CLEANUP = ("panic_in_cleanup", 9, 0x64DF4C0)
ALLOC, ERROR, RESUME, GROW, PANIC = (
    margin[k] for k in ("ALLOC", "ERROR", "RESUME", "GROW", "PANIC"))
PLAN = {
    ROWS: (1518, "SpecFromIterNested", [STEP, GET, CONVERT, ALLOC, GET, CONVERT, GROW,
                                       *PANIC, ERROR, DROP, CLEANUP, DROP, VECTOR, RESUME, CLEANUP]),
    NEXT: (507, "4next17", PANIC),
    **{a: margin["PLAN"][a] for a in (GROW[2], 0x2EF3680)},
}


def trace(node):
    sites = {}
    for va, checks in [
        (0x2F10640, [
            (0x262, "shl", "rdx, 5"), (0x2C9, "mov", "qword ptr [rsp + 0xe8], r15"),
            (0x2D6, "mov", "qword ptr [rsp + 0xf0], rax"),
            (0x2E3, "lea", "rsi, [rsp + 0xa0]"), (0x2EB, "call", hex(ROWS)),
            (0x304, "cmp", "r14, 2"),
        ]),
        (ROWS, [
            (0x63, "lea", "rax, [r15 + 0x20]"), (0x6E, "lea", "r12, [r15 + 0x14]"),
            (0x83, "call", hex(NEXT)), (0x97, "mov", "rdi, qword ptr [rbp + 0x48]"),
            (0xA1, "call", hex(GET[2])), (0xA9, "je", "0x2ee5ea0"),
            (0xC8, "movabs", "rcx, 0x8000000000000001"), (0xD5, "je", "0x2ee5ea0"),
            (0xEE, "mov", "qword ptr [rax], 0"), (0xF5, "mov", "qword ptr [rax + 8], 8"),
            (0xFD, "mov", "qword ptr [rax + 0x10], 0"), (0x159, "mov", "edi, 0x160"),
            (0x430, "call", hex(GET[2])), (0x438, "je", "0x2ee6080"),
            (0x46F, "je", "0x2ee6080"), (0x4D7, "mov", "r8d, 0x58"),
            (0x5B3, "call", hex(DROP[2])), (0x5C8, "call", hex(DROP[2])),
            (0x5D9, "call", hex(VECTOR[2])),
        ]),
        (0x2F0FEE0, [
            (0x6BC, "movups", "xmmword ptr [rax + 0x10], xmm4"),
            (0x6D3, "movupd", "xmmword ptr [rax + 0x20], xmm1"),
            (0x6D8, "movsd", "qword ptr [rax + 0x30], xmm0"),
            (0x6DD, "mov", "qword ptr [rax + 0x38], rdx"),
            (0x6E6, "movups", "xmm0, xmmword ptr [rcx]"),
            (0x6F0, "mov", "dword ptr [rax + 0x50], ecx"),
        ]),
        (VECTOR[2], [(0x13, "call", "0x2ee8820"), (0x20, "imul", "rsi, rax, 0x58")]),
        (DROP[2], [(0x56, "shl", "rsi, 5"), (0x86, "call", "0x2f0a890")]),
    ]:
        ins = {i.address-va: i for i in node.instructions(va)}
        for off, op, args in checks:
            i = ins[off]
            require((i.mnemonic, i.op_str) == (op, args), hex(i.address))
            sites[hex(i.address)] = [hex(va), i.bytes.hex(), op, args]
    return dict(caller=node.frame(0x2F10640), sites=sites,
                edges={hex(a): node.frame(a) for a in (GET[2], 0x2F0FEE0, DROP[2], VECTOR[2])})


def data(node, obj, rows):
    slots = {0x64E8B50: 0x2F0FEE0, 0x64DF4C0: 0x1680CAB,
             0x64DF830: 0x1680C10, **dict.fromkeys(margin["LOCS"], 0x43A956)}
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
    alt = p["objects"](build / "wide")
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
        require(len(other) == 1546, "96-byte row control")
        print(hex(va), "unique of", len(spans), "same-size single-start FDEs, control", len(other))
        row.update(start=va, end=va+len(raw), label=label, source_offset=len(blob),
                   source_body_sha256=row.pop("raw_sha256"), relocations=row.pop("fields"),
                   examined=len(spans), matches=matches)
        records.append(row)
        blob.extend(raw)
    deps = HERE.parent / "RE-010-i3924-json-struct-variant-fields/harness"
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
                            dependency="rust-alloc",
                            source_kind="Rust owner filter_map Vec collector",
                            boundary_basis="Full #115 FDE, owner lookup call path, rustc 1.95.0 symbol, CFI and LSDA",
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
