"""RE-012 #3921. Compare the market collection and follow its actual Rust edges."""
import argparse
import io
import json
from pathlib import Path
import runpy
import struct

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
prior = runpy.run_path(str(HERE.parent / "RE-012-info-margin-rows-115/census.py"))
base, q, relocs = (prior[k] for k in ("base", "q", "relocs"))
sha, require = q["sha"], q["require"]
ALLOC, ERROR, FREE, COPY, RESUME = (base[k] for k in ("ALLOC", "ERROR", "FREE", "COPY", "RESUME"))
WINDOW_PREFIX = "node115-info-market-universe-"
COLLECT, FOLD, ITEM, DROP = 0x2EE5820, 0x2EDDFA0, 0x2F18430, 0x2EE9350
ROOTS = {COLLECT: "Collect market rows for the meta universe"}
ADD = ("panic_const_add_overflow", 9, 0x64DF520)
PDI = ("anon.", 2, 0x6461258)
PLAN = {
    COLLECT: (253, "spec_from_iter_nested", [ERROR, ALLOC, ("_rjem_mallocx", 9, 0x64DF590),
                                            ("4fold17", 4, FOLD), ERROR,
                                            ("Vec$LT$rows..Item", 4, DROP), RESUME]),
    FOLD: (519, "4fold17", [ALLOC, COPY, ("4item17", 4, ITEM), PDI,
                            ("panic_const_mul_overflow", 9, 0x64DF870), PDI, ADD,
                            ("anon.", 2, 0x6461240), ADD, ERROR, RESUME]),
    DROP: (120, "Vec$LT$rows..Item", [FREE, FREE]),
    ITEM: (634, "4item17", [("table", 9, 0x64E6DC0), ("settings", 9, 0x64E6C20), FREE, RESUME]),
}


def bindings(node, elf, sec):
    slots = {0x64E6DC0: 0x3C43150, 0x64E6C20: 0x449D7F0, 0x64DF520: 0x1681DA0,
             0x64DF870: 0x1681DC0, 0x6461240: 0x4354FC, 0x6461258: 0x448F4E}
    dyn = ELFFile(io.BytesIO(node.data)).get_section_by_name(".rela.dyn")
    require(sorted((a, k, v) for a, k, v in struct.iter_unpack("<QQq", dyn.data()) if a in slots)
            == sorted((a, 8, v) for a, v in slots.items()), "relative slots")
    paths = {}
    refs = [s for _, k, _, _, s in relocs(elf, sec.name) if k == 2]
    for ref, addr in zip(refs, [0x6461258, 0x6461258, 0x6461240], strict=True):
        data = elf.get_section(ref["st_shndx"])
        (off, kind, _, add, text), = relocs(elf, data.name)
        require((off, kind, add, ref["st_value"]) == (0, 1, 0, 0), "source path field")
        obj = data.data()
        raw = node.read(addr, 24, ".data.rel.ro")
        name = node.read(slots[addr], struct.unpack("<QQII", raw)[1], ".rodata")
        src = elf.get_section(text["st_shndx"]).data()[text["st_value"]:][:struct.unpack("<QQII", obj)[1]]
        if addr == 0x6461240:
            require(name == src and name.endswith(b"adapters/enumerate.rs") and raw == obj, "enumerate")
        else:
            require(name == b"l1/src/asset/pdi.rs" and src.endswith(b"rows.rs") and raw != obj, "PDI gap")
        paths[hex(addr)] = [name.decode(), raw.hex(), src.decode(), obj.hex()]
    return dict(relative=slots, locations=paths, common=base["bindings"](node))


def partial(node, elf, sec, wrong):
    va = ITEM
    size, tag, plan = PLAN[va]
    target, raw = node.code(va), sec.data()
    require(len(target) == len(raw) == size, "row extent")
    fields = []
    for (off, kind, name, add, _), (label, k, dest) in zip(relocs(elf, sec.name), plan, strict=True):
        require((kind, add) == (k, -4) and label in name and raw[off:off+4] == bytes(4), "row edge")
        fields.append(dict(offset=off, symbol=name, kind=kind, addend=add, dest=hex(dest)))
    placed = base["place"](va, raw, fields)
    diff = [i for i, (x, y) in enumerate(zip(target, placed)) if x != y]
    require(len(diff) == 41 and min(diff) == 466 and max(diff) < 508, "row mismatch")
    require(all(placed[f["offset"]:f["offset"]+4] == target[f["offset"]:f["offset"]+4]
                for f in fields), "row placements")
    # Decode the entire divergent block. In both sequences, only the input
    # name copy uses a temporary SIMD register. The rate ends in xmm0.
    def block(b):
        ins = list(q["MD"].disasm(b[466:508], 466))
        require(len(ins) == 10 and ins[-1].address + ins[-1].size == 508, "block extent")
        return [(i.address, i.mnemonic + " " + i.op_str) for i in ins]
    original, candidate = block(target), block(placed)
    order = [9, 0, 1, 2, 3, 5, 6, 4, 7, 8]
    for i, j in enumerate(order):
        op = original[j][1]
        if j in (3, 4):
            op = op.replace("xmm0", "xmm1")
        require(candidate[i][1] == op, "unexpected instruction change")
    # Both empty-table arms must change, including the empty ring fast path.
    changed = [i for i, (x, y) in enumerate(zip(raw, wrong, strict=True)) if x != y]
    require(changed == [0x6B, 0x197] and all(raw[i] == target[i] == 3 and wrong[i] == 4
            for i in changed), "fallback")
    return dict(start=va, fde=node.frame(va), target=target.hex(), raw=raw.hex(), placed=placed.hex(),
                fields=fields, raw_equal=sum(x == y for x, y in zip(target, raw)), differences=diff,
                original=original, candidate=candidate, unwind=base["unwind"](node, elf, sec, va),
                wrong_fallback=wrong.hex(), changed=changed)


def boundaries(node):
    records = {}
    for va, anchors in {
        COLLECT: {0x2EE5836: "movabs rcx, 0x7fffffffffffffe0", 0x2EE5846: "or rcx, 0x18",
                  0x2EE584A: "cmp rax, rcx", 0x2EE587E: "mov eax, 8", 0x2EE589B: "shr r14, 5",
                  0x2EE58D5: "call 0x2eddfa0", 0x2EE5910: "call 0x2ee9350"},
        FOLD: {0x2EDE010: "mov eax, 0x2710", 0x2EDE0C2: "call 0x2f18430"},
        ITEM: {0x2F18499: "mov bpl, 3", 0x2F185C5: "mov bpl, 3", 0x2F185F7: "cmp cl, 3"},
        0x3C43150: {0x3C4315D: "cmp edx, 0x32", 0x3C43160: "jae 0x3c43191"},
        0x449D7F0: {0x449D80A: "mov byte ptr [rdi + 8], 3", 0x449D902: "movsd qword ptr [rdi], xmm0",
                    0x449D906: "mov byte ptr [rdi + 8], bpl", 0x449D918: "mov dword ptr [rdi + 0x10], r15d",
                    0x449D91C: "mov qword ptr [rdi + 0x14], rax"},
    }.items():
        code = {i.address: i for i in node.instructions(va)}
        ops = {}
        for addr, text in anchors.items():
            ins = code[addr]
            require(ins.mnemonic + " " + ins.op_str == text, "boundary")
            ops[hex(addr)] = [text, ins.bytes.hex()]
        records[hex(va)] = dict(fde=node.frame(va), anchors=ops)
    return records


def census(build):
    node = q["Image"](q["NODE"])
    print("node115", q["SHA"])
    objects = prior["functions"](build / "rows")
    control = prior["functions"](build / "fallback")
    symbol, = [n for n in objects if PLAN[COLLECT][1] in n]
    links = {COLLECT: symbol}
    matches = {}
    for va in (COLLECT, FOLD, DROP):
        sym = links[va]
        elf, sec = objects[sym]
        require(PLAN[va][1] in sym, "callee")
        row = base["compare"](node, elf, sec, va, PLAN[va])
        row.update(symbol=sym, instructions=len(node.instructions(va)))
        for field in row["fields"]:
            dest = int(field["dest"], 16)
            if dest in PLAN:
                require(dest not in links, "ambiguous call")
                links[dest] = field["symbol"]
        matches[va] = row
    other, = [s for n, (_, s) in control.items() if "4item17" in n]
    gap = partial(node, *objects[links[ITEM]], other.data())
    print("0x2f18430", gap["raw_equal"], "raw, 593/634 placed, 41 different. Rejected fallback 4.")
    calls = {i.address: i.bytes.hex() for i in node.instructions(0x2F18A60)
             if i.mnemonic == "call" and i.op_str == hex(COLLECT)}
    require(list(calls) == [0x2F18AAB], "projection call")
    twins = {}
    for va, row in matches.items():
        raw = bytes.fromhex(row["raw"])
        size = len(raw)
        spans = sorted(a for a, f in node.frames.items() if len(f) == 1 and f[0]["end"] - a == size)
        mask = {i for f in row["fields"] for i in range(f["offset"], f["offset"]+4)}
        equal = [a for a in spans if all(i in mask or x == y for i, (x, y) in enumerate(zip(node.code(a), raw)))]
        twins[hex(va)] = dict(scanned=len(spans), equal=list(map(hex, equal)))
        require(equal == ([va] if va != DROP else [0x23124E0, 0x29E57C0, 0x29F2D40,
                                                       DROP, 0x2F03930, 0x2F19790]), "twin scan")
    print("Same-size unique-start FDE scan", twins)
    sizes = {}
    for count in (0, 1, (1 << 57)-1, 1 << 57, (1 << 58)-1, 1 << 58):
        span = count * 32
        doubled = span * 2 % (1 << 64)
        reject = span > 0x7FFFFFFFFFFFFFE0 or doubled > 0x7FFFFFFFFFFFFFF8
        require(reject == (count * 64 >= 1 << 63), "allocation boundary")
        sizes[count] = reject
    row = matches.pop(COLLECT)
    blob = bytes.fromhex(row["raw"])
    row.update(start=COLLECT, end=COLLECT+len(blob), label=ROOTS[COLLECT], source_offset=0,
               source_body_sha256=row.pop("raw_sha256"), relocations=row.pop("fields"))
    deps = HERE.parent / "RE-012-info-query-cleanup-115"
    files = [deps / "Cargo.toml", deps / "Cargo.lock", HERE / "rows.rs", HERE / "build.sh",
             HERE.parent / "RE-012-info-margin-rows-115/top.rs"]
    doc = dict(target_sha256=q["SHA"], records=[row], controls=list(matches.values()), partial=gap,
               bindings=bindings(node, *objects[links[FOLD]]), calls=calls, symbols=links, twins=twins,
               allocation_rejected=sizes, boundaries=boundaries(node),
               sources={str(p.relative_to(ROOT)): sha(p.read_bytes()) for p in files})
    return (json.dumps(doc, indent=2, sort_keys=True) + "\n").encode(), blob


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
                            source_kind="first-party clean-room rebuild",
                            boundary_basis="Full #115 FDE, meta market collection call path, rustc 1.95.0 symbol, CFI and LSDA",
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
