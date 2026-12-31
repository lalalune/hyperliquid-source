"""RE-012 #3921. Compare the shared order query and all-DEX iterator on node #115."""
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
WINDOW_PREFIX = "node115-info-open-orders-"
READ, NEXT, COLLECT, SINGLE = 0x2B7C4B0, 0x229AFE0, 0x23477A0, 0x2C6F300
ROOTS = {READ: "openOrders and frontendOpenOrders DEX selection and frontend limit",
         NEXT: "ALL_DEXS open order iteration, per-DEX projection and shared limit"}
DROP, ORDER, CHILD = 0x28287A0, 0x277FC00, 0x230AF10
ONE = ("6single", 4, SINGLE)
IT = ("IntoIter", 4, DROP)
PANIC = ("panic_in_cleanup", 9, 0x64DF4C0)
SLOTS = {0x64E5AE8: 0x421A520, 0x64E6A68: 0x446AF70, 0x64DF4C0: 0x1680CAB}


def route(node):
    elf = ELFFile(io.BytesIO(node.data))
    dyn = elf.get_section_by_name(".rela.dyn")
    slots = {a: (k, v) for a, k, v in struct.iter_unpack("<QQq", dyn.data()) if a in SLOTS}
    require(slots == {a: (8, v) for a, v in SLOTS.items()}, "relative bindings")
    edges = []
    for start, dest, sites in [
        (0x2A4AC50, 0x297AE90, [0x2A4AE04, 0x2A4B1FC]),
        (0x297AE90, READ, [0x297AF05]), (0x2A3D9C0, READ, [0x2A3DC83, 0x2A3DD8B]),
        (READ, COLLECT, [0x2B7C62A]), (COLLECT, NEXT, [0x23477BF, 0x2347954]),
        (READ, SINGLE, [0x2B7C55E]), (NEXT, SINGLE, [0x229B0AA, 0x229B161]),
    ]:
        calls = [i for i in node.instructions(start) if i.mnemonic == "call" and i.op_str == hex(dest)]
        require([i.address for i in calls] == sites, "call sites")
        edges.append(dict(caller=node.frame(start), target=hex(dest),
                          sites={hex(i.address): i.bytes.hex() for i in calls}))
    flags = {}
    for site, flag in [(0x297AEE4, 0), (0x2A3DC60, 1), (0x2A3DD68, 1)]:
        end = 33 if not flag else 35
        b = node.read(site, end + 5, ".text")
        require(b[:7] == b"\xc7\x04\x24" + struct.pack("<I", flag)
                and b[end-7:end] == bytes.fromhex("49c7c1ffffffff"), "frontend flag and limit")
        flags[hex(site)] = b.hex()
    return dict(edges=edges, flags=flags, slots=slots, common=base["bindings"](node))


def census(build):
    node = q["Image"](q["NODE"])
    obj = prior["objects"](build / "rows")
    reader, section = resolve(obj, "orders")
    refs = list(relocs(reader, section.name))
    root = base["compare"](node, reader, section, READ, (409, "orders", [
        ("restricted", 9, 0x64E5AE8), ("lookup", 9, 0x64E6A68), ONE, ("SpecFromIterNested", 4, COLLECT)]))
    gaps = {}
    for field, va, extent in [(refs[2], SINGLE, 110), (refs[3], COLLECT, 967)]:
        e, sec = resolve(obj, field[2], reader)
        require(len(sec.data()) == extent != len(node.code(va)), "unexpected gap")
        gaps[hex(va)] = dict(fde=node.frame(va), raw=sec.data().hex(), target=node.code(va).hex(),
                             fields=[r[:4] for r in relocs(e, sec.name)])
        print(hex(va), extent, "vs", len(node.code(va)), "unmatched")
    advance = [r for r in relocs(e, sec.name) if "4next17" in r[2]]
    require(len(advance) == 2 and advance[0][2] == advance[1][2] and "Take" in advance[0][2], "next")
    it, s = resolve(obj, advance[0][2], e)
    step = base["compare"](node, it, s, NEXT, (644, advance[0][2],
                           [IT, ONE, IT, ONE, COPY, IT, COPY, RESUME, RESUME, RESUME]))
    calls = list(relocs(it, s.name))
    require(calls[1][2] == calls[3][2] == refs[2][2] and
            calls[0][2] == calls[2][2] == calls[5][2], "shared paths")
    owner, drop = resolve(obj, calls[0][2], it)
    row_drop = ("Order", 4, ORDER)
    helpers = [base["compare"](node, owner, drop, DROP,
               (194, "IntoIter", [row_drop, FREE, row_drop, FREE, RESUME, PANIC]))]
    name = next(relocs(owner, drop.name))[2]
    child = ("Order", 4, CHILD)
    for addr in (ORDER, CHILD):
        owner, part = resolve(obj, name, owner)
        helpers.append(base["compare"](node, owner, part, addr, (297, name, [
            FREE, FREE, child, FREE, FREE, child, RESUME, FREE, FREE, RESUME, PANIC])))
        fields = list(relocs(owner, part.name))
        require(fields[2][2] == fields[5][2], "child drop")
        name = fields[2][2]
    records, bodies = [], b""
    for va, row, sym, flips in [(READ, root, "orders", [0x25, 0x3F, 0x52, 0x8B, 0x10F]),
                                (NEXT, step, advance[0][2], [0x1B, 0x1F, 0x3D, 0x8D, 0x94])]:
        body = bytes.fromhex(row["raw"])
        mask = {r["offset"] + j for r in row["fields"] for j in range(4)}
        spans = [a for a, f in node.frames.items() if len(f) == 1 and f[0]["end"] - a == len(body)]
        matches = [a for a in spans if all(i in mask or x == y for i, (x, y) in
                                           enumerate(zip(node.code(a), body, strict=True)))]
        require(matches == [va], "unique FDE")
        for pos in flips:
            bad = bytearray(body)
            bad[pos] ^= 1
            require(pos not in mask and base["place"](va, bad, row["fields"]) != node.code(va), "mutation")
        print(hex(va), "single-start same-size FDEs", len(matches), "/", len(spans))
        row.update(start=va, end=va+len(body), label=ROOTS[va], symbol=sym, source_offset=len(bodies),
                   source_body_sha256=row.pop("raw_sha256"), relocations=row.pop("fields"),
                   examined=len(spans), matches=list(map(hex, matches)), flips=flips)
        bodies += body
        records.append(row)
    controls = {}
    for mode, size in [("always", 401), ("wrong_name", 409)]:
        el, alt = resolve(prior["objects"](build / mode), "orders")
        require(len(alt.data()) == size, "control extent")
        fields = [r[:4] for r in relocs(el, alt.name)]
        controls[mode] = dict(raw=alt.data().hex(), fields=fields)
        if size == 409:
            require(fields == [r[:4] for r in refs], "control fields")
            placed = base["place"](READ, alt.data(), root["relocations"])
            diff = [i for i, (a, b) in enumerate(zip(placed, node.code(READ), strict=True)) if a != b]
            require(diff == [0x5B], "last byte of ALL_DEXS")
            controls[mode]["differences"] = diff
        print(mode, size, "rejected")
    lock = HERE.parent / "RE-010-i3924-json-struct-variant-fields/harness"
    files = [lock / "Cargo.toml", lock / "Cargo.lock", HERE / "rows.rs", HERE / "build.sh",
             HERE.parent / "RE-012-info-margin-rows-115/top.rs", Path(prior["__file__"]), Path(base["__file__"])]
    doc = dict(target_sha256=q["SHA"], records=records, route=route(node), controls=controls,
               gaps=gaps, uncredited_helpers=helpers,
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
                            source_kind="Independent Rust openOrders projection",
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
