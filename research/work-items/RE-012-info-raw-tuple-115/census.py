"""RE-012 #3921. Axum response tuple, cleanup paths and a copy-order gap."""
import argparse
import io
import json
from pathlib import Path
import runpy
import struct

import capstone as cs
from capstone.x86_const import X86_OP_MEM, X86_OP_REG
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
prev = runpy.run_path(str(HERE.parent / "RE-012-info-raw-content-type-115/census.py"))
base, q, relocs, resolve, prior = (prev[k] for k in ("base", "q", "relocs", "resolve", "prior"))
sha, require = q["sha"], q["require"]
FREE, RESUME, PANIC = (prev[k] for k in ("FREE", "RESUME", "PANIC"))
WINDOW_PREFIX = "node115-info-raw-tuple-"
RAW, TUPLE, PARTIAL, ARRAY, PAIR = 0x2ED92E0, 0x2EF3930, 0x2ED9400, 0x2F021D0, 0x2ED96D0
ROOTS = {PARTIAL: "PartialDrop over remaining 56-byte HTTP header pairs",
         ARRAY: "Drop one-element (HeaderName, String) array on raw response unwind"}
DROP = [FREE, FREE, RESUME]
PLAN = {
    PARTIAL: (180, "partial_drop", [FREE, FREE, ("ptr83drop_in_place", 4, PAIR), RESUME, PANIC]),
    ARRAY: (98, "ptr104drop_in_place", DROP),
    PAIR: (98, "ptr83drop_in_place", DROP),
}
# Symbol fragment, actual RELA type and target-informed destination in field order.
LINKS = [
    ("Bytes", 9, 0x64DFD48), ("partial_drop", 4, PARTIAL), ("PROMOTABLE_ODD", 9, 0x64DF8C8),
    ("PROMOTABLE_EVEN", 9, 0x64DF8C0), prev["ALLOC"], ("SHARED_VTABLE", 2, 0x6404008),
    ("anon.", 2, 0x6403FC0), ("try_insert2", 4, 0x2F043F0), ("partial_drop", 4, PARTIAL),
    ("ResponseParts", 4, 0x2F031C0), ("anon.", 2, 0x61A245), ("write_str", 4, 0x2F07390),
    ("Cow", 9, 0x64DFD08), ("anon.", 2, 0x642689), ("anon.", 2, 0x6461528),
    ("anon.", 2, 0x64614B0), ("unwrap_failed", 9, 0x64DF6A0), ("anon.", 2, 0x643D28),
    ("anon.", 2, 0x64616D0), ("anon.", 2, 0x64616B8), ("unwrap_failed", 9, 0x64DF6A0),
    ("handle_alloc_error", 9, 0x64DF490), ("ptr104drop_in_place", 4, ARRAY), PANIC,
    ("bytes..bytes..Shared", 4, 0x161BBF0), PANIC, FREE, RESUME, ("partial_drop", 4, PARTIAL),
    ("ResponseParts", 4, 0x2F031C0), RESUME, PANIC,
]


def copies(code):
    # Input rax is the first word already loaded at +0x16d.
    md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
    md.detail = True
    regs, stores = {"rax": 0xe0}, {}
    pos = 0x17f
    for ins in md.disasm(code[pos:0x1e2], pos):
        require(ins.address == pos and ins.mnemonic in ("mov", "movups", "movaps"), "move block")
        pos += ins.size
        dst, src = ins.operands
        load = src.type == X86_OP_MEM
        mem, reg = (src, dst) if load else (dst, src)
        require(reg.type == X86_OP_REG and mem.type == X86_OP_MEM and mem.size == reg.size
                and not mem.mem.index and not mem.mem.segment, "copy operand")
        name = ins.reg_name(reg.reg)
        require(ins.reg_name(mem.mem.base) == ("rsp" if load else "rbx"), "copy base")
        if load:
            regs[name] = mem.mem.disp
        else:
            for j in range(mem.size):
                require(mem.mem.disp + j not in stores, "duplicate write")
                stores[mem.mem.disp + j] = regs[name] + j
    require(pos == 0x1e2 and stores == {i: 0xe0+i for i in range(128)}, "response byte mapping")
    return stores


def tables(node):
    elf = ELFFile(io.BytesIO(node.data))
    rel = {a: (k, v) for a, k, v in struct.iter_unpack("<QQq", elf.get_section_by_name(".rela.dyn").data())}
    slots = {0x64DFD48: 0x146AAA0, 0x64DFD08: 0x146AE30, 0x64DF8C8: 0x64040C0, 0x64DF8C0: 0x64040E8,
             0x64DF6A0: 0x1680C30, 0x64DF490: 0x141E251}
    for a, entries in {
        0x6404008: [0x161BCF0, 0x161BD60, 0x161BD40, 0x161BEA0, 0x161BC50],
        0x6403FC0: [0x161BD20, 0x161BE20, 0x161BD80, 0x161BEB0, 0x161BCE0],
        0x64040C0: [0x161C5D0, 0x161C7B0, 0x161C670, 0x161C5B0, 0x161C3F0],
        0x64040E8: [0x161C620, 0x161C960, 0x161C820, 0x161C5B0, 0x161C4C0],
    }.items():
        slots.update({a+8*i: d for i, d in enumerate(entries)})
    require(all(rel[a] == (8, v) for a, v in slots.items()), "relative slots")
    return {hex(a): hex(v) for a, v in slots.items()}


def census(build):
    node = q["Image"](q["NODE"])
    obj = prior["objects"](build / "append")
    owner, raw = resolve(obj, "raw_response")
    require(raw.data() == (prev["HERE"] / "bodies.bin").read_bytes(), "caller body")
    edge, = [r for r in relocs(owner, raw.name) if r[0] == 181]
    require(edge[1] == 4 and "IntoResponse" in edge[2] and edge[3] == -4, "tuple symbol")
    call, = [i for i in node.instructions(RAW) if i.address == RAW+180]
    require((call.mnemonic, call.op_str) == ("call", hex(TUPLE)), "tuple call")
    elf, sec = resolve(obj, edge[2], owner)
    target, source = node.code(TUPLE), sec.data()
    require(len(target) == len(source) == 1487, "tuple extent")
    funcs, fields = {}, []
    for r, (fragment, kind, dest) in zip(relocs(elf, sec.name), LINKS, strict=True):
        off, k, name, add, _ = r
        require(k == kind and add == -4 and fragment in name and source[off:off+4] == bytes(4), "link")
        fields.append(dict(offset=off, kind=k, symbol=name, addend=add, dest=hex(dest)))
        if dest in PLAN:
            link = name, *resolve(obj, name, elf)
            require(funcs.setdefault(dest, link) == link, "partial drop symbol")
    placed = base["place"](TUPLE, source, fields)
    diff = [i for i, (x, y) in enumerate(zip(placed, target)) if x != y]
    require((len(diff), min(diff), max(diff)) == (63, 383, 477), "unexpected residual")
    require(copies(source) == copies(target), "different response copy")
    changed = bytearray(source)
    changed[0x183] ^= 1
    require(changed != source, "control")
    try:
        copies(changed)
    except ValueError as exc:
        require(str(exc) == "response byte mapping", "wrong corruption failure")
    else:
        raise ValueError("copy corruption accepted")
    print("tuple 1487 bytes, 32 placed fields, 63 differences, 128 copy offsets checked")
    gap = dict(symbol=edge[2], fde=node.frame(TUPLE), raw=source.hex(), target=target.hex(),
               placed=placed.hex(), differences=diff, fields=fields, unwind=base["unwind"](node, elf, sec, TUPLE))
    alt = prior["objects"](build / "rows")
    sym, = [n for n in alt if "StatusCode" in n and "13into_response" in n]
    e, s = resolve(alt, sym)
    require(len(s.data()) == 1483, "insertion-only build")
    gap["insert_only"] = dict(raw=s.data().hex(), symbol=sym, fields=[r[:4] for r in relocs(e, s.name)])
    rows, blob = [], bytearray()
    for va, plan in PLAN.items():
        name, e, s = funcs[va]
        require(plan[1] in name, "drop symbol")
        row = base["compare"](node, e, s, va, plan)
        if va == PARTIAL:
            sym = row["fields"][2]["symbol"]
            funcs[PAIR] = sym, *resolve(obj, sym, e)
        mask = {r["offset"] + j for r in row["fields"] for j in range(4)}
        body = s.data()
        spans = [a for a, f in node.frames.items() if len(f) == 1 and f[0]["end"] - a == len(body)]
        matches = [a for a in spans if all(i in mask or x == y for i, (x, y) in
                                          enumerate(zip(node.code(a), body, strict=True)))]
        require(va in matches, "missing drop")
        print(hex(va), len(matches), "/", len(spans), "same-size matches")
        row.update(examined=len(spans), matches=list(map(hex, matches)), symbol=name)
        if va == PAIR:
            twin = row
            require(body == funcs[ARRAY][2].data() and PAIR in matches and ARRAY in matches, "twin")
            continue
        row.update(start=va, end=va+len(body), label=ROOTS[va], source_offset=len(blob),
                   source_body_sha256=row.pop("raw_sha256"), relocations=row.pop("fields"))
        rows.append(row)
        blob.extend(body)
    deps = HERE.parent / "RE-002-node115-dep-vendored-crates-axum-core-proof"
    files = [deps / "Cargo.toml", deps / "Cargo.lock", HERE / "rows.rs", HERE / "build.sh",
             prev["HERE"] / "census.py", HERE.parent / "RE-012-info-margin-rows-115/top.rs"]
    doc = dict(target_sha256=q["SHA"], records=rows, uncredited_twin=twin, tuple_gap=gap,
               slots=tables(node), caller=prev["bindings"](node), call_site=hex(call.address),
               sources={str(p.relative_to(ROOT)): sha(p.read_bytes()) for p in files})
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
                            dependency="rust-core", source_kind="Rust core array cleanup for Axum response parts",
                            boundary_basis="Full #115 FDE, Axum tuple cleanup calls, rustc 1.95.0 symbol, CFI and LSDA",
                            source=dict(path=source, encoding="binary", offset=row["source_offset"],
                                        body_sha256=row["source_body_sha256"]),
                            relocations=dict(path=evidence, pointer=["records", i, "relocations"]) if row["relocations"] else None))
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
