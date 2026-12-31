"""RE-012 #3921. Compare the full-row to openOrders conversion and allocation reuse."""
import argparse
import io
import json
from pathlib import Path
import runpy
import struct

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
prior = runpy.run_path(str(HERE.parent / "RE-012-info-borrow-lend-rows-115/census.py"))
base, q, relocs, resolve = (prior[k] for k in ("base", "q", "relocs", "resolve"))
sha, require = q["sha"], q["require"]
ALLOC, ERROR, FREE, COPY, RESUME = (base[k] for k in ("ALLOC", "ERROR", "FREE", "COPY", "RESUME"))
WINDOW_PREFIX = "node115-info-compact-orders-"
MAP, ROW, VECTOR = 0x231DA00, 0x2F142A0, 0x2EEA880
ROOTS = {ROW: "Convert frontend order to openOrders and release unneeded owners",
         MAP: "Vec in-place collection of 88-byte openOrders rows from 168-byte records"}
DROP, ORDER, CHILD, NESTED = 0x28287A0, 0x277FC00, 0x230AF10, 0x2EE7A10
PANIC = ("panic_in_cleanup", 9, 0x64DF4C0)
SLOTS = {0x64EFA28: 0x5CAD7B0, 0x64E4FC8: ROW, 0x64DF490: 0x141E251, 0x64DF4C0: 0x1680CAB}
DEST = ("Order", 4, ORDER)
IT = ("IntoIter", 4, DROP)


def route(node):
    elf = ELFFile(io.BytesIO(node.data))
    dyn = elf.get_section_by_name(".rela.dyn")
    slots = {a: (k, v) for a, k, v in struct.iter_unpack("<QQq", dyn.data()) if a in SLOTS}
    require(slots == {a: (8, v) for a, v in SLOTS.items()}, "relative bindings")
    caller = node.instructions(0x297AE90)
    require([(i.address, i.op_str) for i in caller if i.mnemonic == "call" and i.op_str.startswith("0x")]
            == [(0x297AF05, "0x2b7c4b0"), (0x297AF47, hex(MAP)), (0x297AFF8, hex(RESUME[2]))], "reader edges")
    ins = {i.address: i for i in node.instructions(MAP)}
    load, call = ins[0x231DA5D], ins[0x231DAA2]
    require(load.address + load.size + load.disp == 0x64E4FC8 and load.op_str.startswith("r14,")
            and call.mnemonic == "call" and call.op_str == "r14", "conversion slot")
    return dict(slots=slots, common=base["bindings"](node), caller=node.frame(0x297AE90),
                reader=node.read(0x297AF05, 0x47, ".text").hex(), load=load.bytes.hex(), call=call.bytes.hex())


def exceptions(node, elf, sec, va):
    """Check the complete selected CIE and LSDA, and retain both FDEs."""
    frame = node.frame(va)
    raw = elf.get_section_by_name(".eh_frame").data()
    rel = [r[:4] for r in relocs(elf, ".eh_frame")]
    pc, = [o for o, k, n, a in rel if (k, n, a) == (2, sec.name, 0)]
    start = pc - 8
    offset = pc - 4 - struct.unpack_from("<I", raw, pc - 4)[0]
    cie = raw[offset:offset+32]
    require(cie[:4] == struct.pack("<I", 28) and cie[19:23] == bytes(4)
            and (offset+19, 2, "DW.ref.rust_eh_personality", 0) in rel, "CIE field")
    slot = ".data.DW.ref.rust_eh_personality"
    require(elf.get_section_by_name(slot).data() == bytes(8) and
            [r[:4] for r in relocs(elf, slot)] == [(0, 1, "rust_eh_personality", 0)], "personality slot")
    linked = node.read(frame["cie"], 32, ".eh_frame")
    placed = cie[:19] + struct.pack("<i", 0x64EFA28 - frame["cie"] - 19) + cie[23:]
    require(placed == linked, "CIE placement")
    name = sec.name.replace(".text.", ".gcc_except_table.")
    lsda = elf.get_section_by_name(name).data()
    require((pc+9, 2, name, 0) in rel and elf.get_section_by_name(".rela"+name) is None,
            "LSDA relocation")
    require(node.read(frame["lsda"], len(lsda), ".gcc_except_table") == lsda, "full LSDA")
    source = raw[start:start+4+struct.unpack_from("<I", raw, start)[0]]
    addr = frame["fde"]
    size = int.from_bytes(node.read(addr, 4, ".eh_frame"), "little") + 4
    target = node.read(addr, size, ".eh_frame")
    require(len(source) == size + 4 and source[21:] == target[21:] + bytes(4), "CFI padding")
    require(source[8:12] == source[17:21] == bytes(4) and source[12:17] == target[12:17], "FDE body")
    require(struct.unpack_from("<Ii", target, 4) == (addr+4-frame["cie"], va-addr-8)
            and struct.unpack_from("<i", target, 17)[0] == frame["lsda"]-addr-17, "frame references")
    return dict(cie=cie.hex(), linked_cie=linked.hex(), lsda=lsda.hex(),
                source_fde=source.hex(), target_fde=target.hex())


def census(build):
    node = q["Image"](q["NODE"])
    obj = prior["objects"](build / "rows")
    e, s = resolve(obj, "compact")
    collect, = relocs(e, s.name)
    require("from_iter_in_place" in collect[2], "probe entry")
    e, s = resolve(obj, collect[2], e)
    mapping = base["compare"](node, e, s, MAP, (641, collect[2], [
        ("4from17", 9, 0x64E4FC8), COPY, DEST, FREE, ("_rjem_realloc", 9, 0x64DF588),
        IT, ("handle_alloc_error", 9, 0x64DF490), ("InPlaceDrop", 4, 0x2775B70), PANIC,
        DEST, PANIC, ("InPlaceDstDataSrcBufDrop", 4, 0x2302070), IT, RESUME, PANIC]))
    fields = list(relocs(e, s.name))
    require(fields[2][2] == fields[9][2] and fields[5][2] == fields[12][2], "cleanup paths")
    name = fields[0][2]
    owner, part = resolve(obj, name, e)
    row = base["compare"](node, owner, part, ROW, (261, name, [
        FREE, ("4drop17", 4, VECTOR), FREE, FREE, RESUME, FREE, FREE, RESUME]))
    row["exceptions"] = exceptions(node, owner, part, ROW)
    mapping["exceptions"] = exceptions(node, e, s, MAP)
    helpers = []

    def follow(parent, field, addr, size, plan):
        elf, sec = resolve(obj, field[2], parent)
        helpers.append(base["compare"](node, elf, sec, addr, (size, field[2], plan)))
        return elf, list(relocs(elf, sec.name))

    follow(e, fields[7], 0x2775B70, 98, [FREE])
    follow(e, fields[11], 0x2302070, 120, [FREE, FREE])
    it, drops = follow(e, fields[5], DROP, 194, [DEST, FREE, DEST, FREE, RESUME, PANIC])
    nested = ("Order", 4, NESTED)
    vec, items = follow(owner, list(relocs(owner, part.name))[1], VECTOR, 119,
                        [nested, nested, RESUME, PANIC])
    require(items[0][2] == items[1][2] and drops[0][2] == drops[2][2], "loop edges")
    gaps = []
    for elf, ref, addr in [(it, drops[0], ORDER), (e, fields[2], CHILD)]:
        a, b = resolve(obj, ref[2], elf)
        require(len(b.data()) == 196 and len(node.code(addr)) == 297, "outlined drop")
        gaps.append(dict(fde=node.frame(addr), symbol=ref[2], raw=b.data().hex(), target=node.code(addr).hex(),
                         fields=[r[:4] for r in relocs(a, b.name)]))
        print(hex(addr), "196 vs 297 unmatched")
    follow(vec, items[0], NESTED, 297,
           [FREE, FREE, nested, FREE, FREE, nested, RESUME, FREE, FREE, RESUME, PANIC])
    controls = {}
    for mode, expected in [("reorder", 23), ("trigger", 1)]:
        other = prior["objects"](build / mode)
        sym, = [n for n in other if "4from17" in n and "Simple" in n]
        oe, alt = resolve(other, sym)
        refs = [r[:4] for r in relocs(oe, alt.name)]
        require(len(alt.data()) == 261 and refs == [r[:4] for r in relocs(owner, part.name)], "control layout")
        placed = base["place"](ROW, alt.data(), row["fields"])
        diff = [i for i, (a, b) in enumerate(zip(placed, node.code(ROW), strict=True)) if a != b]
        require(len(diff) == expected, "negative build")
        controls[mode] = dict(symbol=sym, fields=refs, raw=alt.data().hex(), placed=placed.hex(), differences=diff)
        print(mode, len(diff), "placed differences")
    records, bodies = [], b""
    for va, entry, sym in [(ROW, row, name), (MAP, mapping, collect[2])]:
        body = bytes.fromhex(entry["raw"])
        mask = {r["offset"] + j for r in entry["fields"] for j in range(4)}
        spans = [a for a, f in node.frames.items() if len(f) == 1 and f[0]["end"] - a == len(body)]
        matches = [a for a in spans if all(i in mask or x == y for i, (x, y) in
                                           enumerate(zip(node.code(a), body, strict=True)))]
        require(matches == [va], "unique FDE")
        for pos in range(len(body)):
            if pos not in mask:
                bad = bytearray(body)
                bad[pos] ^= 1
                require(base["place"](va, bad, entry["fields"]) != node.code(va), "accepted mutation")
        print(hex(va), "single-start same-size FDEs", len(matches), "/", len(spans))
        entry.update(start=va, end=va+len(body), label=ROOTS[va], symbol=sym, source_offset=len(bodies),
                     source_body_sha256=entry.pop("raw_sha256"), relocations=entry.pop("fields"),
                     examined=len(spans), matches=list(map(hex, matches)), flips=len(body)-len(mask))
        bodies += body
        records.append(entry)
    lock = HERE.parent / "RE-010-i3924-json-struct-variant-fields/harness"
    files = [lock / "Cargo.toml", lock / "Cargo.lock", HERE / "rows.rs", HERE / "build.sh",
             HERE.parent / "RE-012-info-margin-rows-115/top.rs", Path(prior["__file__"]), Path(base["__file__"])]
    doc = dict(target_sha256=q["SHA"], records=records, route=route(node), controls=controls,
               uncredited_helpers=helpers, gaps=gaps,
               sources={str(p.relative_to(ROOT)): sha(p.read_bytes()) for p in files})
    return (json.dumps(doc, indent=2, sort_keys=True) + "\n").encode(), bodies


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
                            source_kind="Independent Rust openOrders conversion and Vec collection",
                            boundary_basis="Full #115 FDE, openOrders query chain, rustc 1.95.0 symbol, CFI and LSDA",
                            source=dict(path=source, encoding="binary", offset=row["source_offset"],
                                        body_sha256=row["source_body_sha256"]),
                            relocations=dict(path=evidence, pointer=["records", i, "relocations"]) if row["relocations"] else None))
    windows[1]["dependency"] = "rust-alloc"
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
