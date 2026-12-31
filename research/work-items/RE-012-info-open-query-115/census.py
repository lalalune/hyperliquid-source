"""RE-012 #3921. Compare the openOrders reader on node #115."""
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
FREE, COPY, RESUME = (base[k] for k in ("FREE", "COPY", "RESUME"))
WINDOW_PREFIX = "node115-info-open-query-"
READ, SHARED, MAP, NEXT = 0x297AE90, 0x2B7C4B0, 0x231DA00, 0x229AFE0
ROOTS = {READ: "openOrders name validation, full row query, compact result and unwind"}
compact = runpy.run_path(str(HERE.parent / "RE-012-info-compact-orders-115/census.py"))
PANIC, DEST, IT = (compact[k] for k in ("PANIC", "DEST", "IT"))


def route(node):
    table = 0x64428E0
    elf = ELFFile(io.BytesIO(node.data))
    rel = {a: (k, v) for a, k, v in struct.iter_unpack("<QQq", elf.get_section_by_name(".rela.dyn").data())
           if table <= a < table + 32}
    require(rel == {table: (8, 0x29EFBF0), table+24: (8, 0x2979800)}, "vtable targets")
    data = node.read(table, 32, ".data.rel.ro")
    require(struct.unpack("<QQQQ", data) == (0, 80, 8, 0), "vtable size and alignment")
    poll = {i.address: i for i in node.instructions(0x297F8C0)}
    load, call = poll[0x297F967], poll[0x297F987]
    require(load.mnemonic == "lea" and load.address + load.size + load.disp == table
            and call.mnemonic == "call" and call.op_str == "qword ptr [rax + 0x18]", "poll")
    edges = []
    for src, dest, sites in [(0x2979800, 0x29CCA90, [0x297987C]),
                             (0x29CCA90, 0x2A4AC50, [0x29CCB1B, 0x29CD2BC]),
                             (0x2A4AC50, READ, [0x2A4AE04, 0x2A4B1FC])]:
        refs = {i.address: i.bytes.hex() for i in node.instructions(src)
                if i.mnemonic == "call" and i.op_str == hex(dest)}
        require(list(refs) == sites, "timed reader")
        edges.append(dict(frame=node.frame(src), target=hex(dest), calls=refs))
    return dict(vtable=data.hex(), slots=rel, edges=edges, poll=node.read(load.address, 38, ".text").hex(),
                projection=compact["route"](node))


def exceptions(node, elf, sec):
    """Resolve both PC32 fields and the CIE reference in the complete FDE."""
    f = node.frame(READ)
    raw = elf.get_section_by_name(".eh_frame").data()
    rel = [r[:4] for r in relocs(elf, ".eh_frame")]
    pc, = [o for o, k, n, a in rel if (k, n, a) == (2, sec.name, 0)]
    start = pc - 8
    pointer = pc - 4 - struct.unpack_from("<I", raw, pc - 4)[0]
    cie = bytearray(raw[pointer:pointer+32])
    require(cie[:4] == struct.pack("<I", 28) and cie[19:23] == bytes(4)
            and (pointer+19, 2, "DW.ref.rust_eh_personality", 0) in rel, "CIE")
    slot = ".data.DW.ref.rust_eh_personality"
    require(elf.get_section_by_name(slot).data() == bytes(8) and
            [r[:4] for r in relocs(elf, slot)] == [(0, 1, "rust_eh_personality", 0)], "personality")
    original = cie.hex()
    struct.pack_into("<i", cie, 19, 0x64EFA28 - f["cie"] - 19)
    require(cie == node.read(f["cie"], 32, ".eh_frame"), "placed CIE")
    name = sec.name.replace(".text.", ".gcc_except_table.")
    lsda = elf.get_section_by_name(name).data()
    require((pc+9, 2, name, 0) in rel and elf.get_section_by_name(".rela"+name) is None
            and lsda == node.read(f["lsda"], len(lsda), ".gcc_except_table"), "complete LSDA")
    src = raw[start:start+4+struct.unpack_from("<I", raw, start)[0]]
    require(src[8:12] == src[17:21] == bytes(4), "PC32 fields")
    placed = bytearray(src)
    addr = f["fde"]
    struct.pack_into("<Ii", placed, 4, addr + 4 - f["cie"], READ - addr - 8)
    struct.pack_into("<i", placed, 17, f["lsda"] - addr - 17)
    require(placed == node.read(addr, len(placed), ".eh_frame"), "complete FDE")
    return dict(cie=original, linked_cie=cie.hex(), lsda=lsda.hex(),
                source_fde=src.hex(), linked_fde=placed.hex())


def census(build):
    node = q["Image"](q["NODE"])
    obj = prior["objects"](build / "rows")

    def query(objects):
        caller, entry = resolve(objects, "call")
        edge, = relocs(caller, entry.name)
        require(edge[1] == 4 and "4open17" in edge[2] and edge[3] == -4, "probe call")
        return edge[2], *resolve(objects, edge[2], caller)

    name, e, s = query(obj)
    body = s.data()
    row = base["compare"](node, e, s, READ, (365, name, [
        FREE, ("6orders", 4, SHARED), ("from_iter_in_place", 4, MAP), FREE, FREE, RESUME]))
    frame = row["unwind"]
    require(frame["cfi"] == frame["target_cfi"] and frame["sites"] == [[84, 104, 335, 0], [188, 177, 0, 0]],
            "reader frame")
    row["exceptions"] = exceptions(node, e, s)
    fields = list(relocs(e, s.name))
    helpers, gaps = [], {}

    def follow(owner, ref, va, length, plan=None):
        elf, sec = resolve(obj, ref[2], owner)
        refs = list(relocs(elf, sec.name))
        if plan is None:
            require(len(sec.data()) == length != len(node.code(va)), "gap")
            gaps[hex(va)] = dict(fde=node.frame(va), raw=sec.data().hex(), target=node.code(va).hex(),
                                 symbol=ref[2], fields=[r[:4] for r in refs])
            print(hex(va), length, "vs", len(node.code(va)), "unmatched")
        else:
            helpers.append(base["compare"](node, elf, sec, va, (length, ref[2], plan)))
        return elf, refs

    shared, dispatch = follow(e, fields[1], SHARED, 406)
    alloc, paths = follow(e, fields[2], MAP, 641, [
        ("4from17", 9, 0x64E4FC8), COPY, DEST, FREE, ("_rjem_realloc", 9, 0x64DF588),
        IT, ("handle_alloc_error", 9, 0x64DF490), ("InPlaceDrop", 4, 0x2775B70), PANIC,
        DEST, PANIC, ("InPlaceDstDataSrcBufDrop", 4, 0x2302070), IT, RESUME, PANIC])
    follow(alloc, paths[0], 0x2F142A0, 345)
    follow(alloc, paths[7], 0x2775B70, 98, [FREE])
    follow(alloc, paths[11], 0x2302070, 120, [FREE, FREE])
    it, drops = follow(alloc, paths[5], IT[2], 194, [DEST, FREE, DEST, FREE, RESUME, PANIC])
    require(paths[5][2] == paths[12][2] and paths[2][2] == paths[9][2] == drops[0][2] == drops[2][2],
            "same input destructor")
    child = ("Order", 4, 0x230AF10)
    plan = [FREE, FREE, child, FREE, FREE, child, RESUME, FREE, FREE, RESUME, PANIC]
    parent, recursive = follow(it, drops[0], DEST[2], 297, plan)
    _, nested = follow(parent, recursive[2], child[2], 297, plan)
    require(drops[0][2] != recursive[2][2] == recursive[5][2] == nested[2][2] == nested[5][2],
            "distinct outer and recursive drop symbols")
    collect, refs = follow(shared, dispatch[3], 0x23477A0, 967)
    step, = {r[2] for r in refs if "4next17" in r[2]}
    one = ("6single", 4, 0x2C6F300)
    _, calls = follow(collect, next(r for r in refs if r[2] == step), NEXT, 644,
                      [IT, one, IT, one, COPY, IT, COPY, RESUME, RESUME, RESUME])
    require(calls[1][2].removeprefix(".text.") == dispatch[2][2].removeprefix(".text."), "per-DEX query")
    follow(shared, dispatch[2], one[2], 110)
    ins = {i.address: i for i in node.instructions(READ)}
    cmp, branch = ins[0x297AEAC], ins[0x297AEB0]
    require(cmp.mnemonic == "cmp" and cmp.op_str == "r12, 0x65" and
            branch.mnemonic == "jb" and branch.operands[0].imm == 0x297AED4, "name guard")
    cases = [0, 99, 100, 101, 102, 2**64-1]
    accepted = [n < cmp.operands[1].imm for n in cases]
    require(accepted == [True, True, True, False, False, False], "boundary")
    mask = {r["offset"] + j for r in row["fields"] for j in range(4)}
    spans = [a for a, f in node.frames.items() if len(f) == 1 and f[0]["end"] - a == len(body)]
    matches = [a for a in spans if all(i in mask or x == y for i, (x, y) in
                                      enumerate(zip(node.code(a), body, strict=True)))]
    require(matches == [READ], "unique reader")
    print("single-start same-size FDEs", len(matches), "/", len(spans))
    controls = {}
    for mode, size in [("limit", 365), ("lifetime", 368)]:
        sym, elf, alt = query(prior["objects"](build / mode))
        require(len(alt.data()) == size, "control extent")
        rel = [r[:4] for r in relocs(elf, alt.name)]
        controls[mode] = dict(symbol=sym, raw=alt.data().hex(), fields=rel)
        if size == 365:
            require(rel == [r[:4] for r in fields], "control fields")
            placed = base["place"](READ, alt.data(), row["fields"])
            diff = [i for i, (a, b) in enumerate(zip(placed, node.code(READ), strict=True)) if a != b]
            require(diff == [31], "limit byte")
            controls[mode]["differences"] = diff
        print(mode, size, "rejected")
    for i in range(len(body)):
        if i not in mask:
            bad = bytearray(body)
            bad[i] ^= 1
            require(base["place"](READ, bad, row["fields"]) != node.code(READ), "mutation")
    for r in row["fields"]:
        bad = dict(r, dest=hex(int(r["dest"], 16)+1))
        require(base["place"](READ, body, [bad if x == r else x for x in row["fields"]])
                != node.code(READ), "accepted field shift")
    row.update(start=READ, end=READ+len(body), label=ROOTS[READ], symbol=name, source_offset=0,
               source_body_sha256=row.pop("raw_sha256"), relocations=row.pop("fields"),
               examined=len(spans), matches=list(map(hex, matches)))
    lock = HERE.parent / "RE-010-i3924-json-struct-variant-fields/harness"
    files = [lock / "Cargo.toml", lock / "Cargo.lock", HERE / "rows.rs", HERE / "build.sh",
             HERE.parent / "RE-012-info-margin-rows-115/top.rs", Path(prior["__file__"]), Path(base["__file__"]), Path(compact["__file__"])]
    doc = dict(target_sha256=q["SHA"], records=[row], route=route(node), controls=controls,
               gaps=gaps, boundary=dict(lengths=cases,accepted=accepted), uncredited_helpers=helpers,
               sources={str(p.relative_to(ROOT)): sha(p.read_bytes()) for p in files})
    return (json.dumps(doc, indent=2, sort_keys=True) + "\n").encode(), body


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
                            source_kind="Independent Rust openOrders reader",
                            boundary_basis="Full #115 FDE, openOrders query chain, rustc 1.95.0 symbol, CFI and LSDA",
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
