"""RE-012 #3921. Compare the complete exchangeStatus reader in node #115."""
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
READ, DROP, DISPLAY = 0x2B7C760, 0x2C9F010, 0x3D5C9B0
WINDOW_PREFIX = "node115-info-exchange-status-"
LABEL = "exchangeStatus strict post-only time comparison, optional diagnostic and milliseconds"


def route(node):
    table = 0x64427A0
    elf = ELFFile(io.BytesIO(node.data))
    rel = {a: (k, v) for a, k, v in struct.iter_unpack("<QQq", elf.get_section_by_name(".rela.dyn").data())
           if table <= a < table + 32}
    require(rel == {table: (8, 0x29EC2E0), table + 24: (8, 0x2978900)}, "poll bindings")
    raw = node.read(table, 32, ".data.rel.ro")
    require(struct.unpack("<QQQQ", raw) == (0, 32, 8, 0), "vtable layout")
    ins = {i.address: i for i in node.instructions(0x297E1B0)}
    load, call = ins[0x297E214], ins[0x297E230]
    require(load.mnemonic == "lea" and load.address + load.size + load.disp == table
            and call.mnemonic == "call" and call.op_str == "qword ptr [rax + 0x18]", "poll site")
    edges = []
    for start, dest, sites in [
        (0x2978900, 0x29D8A30, [0x2978949]),
        (0x29D8A30, 0x2A42A60, [0x29D8AA9, 0x29D92B2]),
        (0x2A42A60, READ, [0x2A42B62, 0x2A42C80]),
        (READ, DROP, [0x2B7CA04, 0x2B7CA19]),
    ]:
        calls = [i for i in node.instructions(start) if i.mnemonic == "call" and i.op_str == hex(dest)]
        require([i.address for i in calls] == sites, "caller chain")
        edges.append(dict(caller=node.frame(start), target=hex(dest),
                          sites={hex(i.address): i.bytes.hex() for i in calls}))
    return dict(edges=edges, table=hex(table), raw=raw.hex(), relative=rel,
                poll=node.read(load.address, call.address + call.size - load.address, ".text").hex(),
                common=base["bindings"](node))


def chrono(folder, name):
    found = []
    for path in sorted(folder.glob("top.chrono*.o")):
        elf = ELFFile(io.BytesIO(path.read_bytes()))
        entry = elf.get_section_by_name(".symtab").get_symbol_by_name(name)
        if entry:
            for sym in entry:
                if sym["st_info"]["type"] == "STT_FUNC" and sym["st_size"]:
                    sec = elf.get_section(sym["st_shndx"])
                    require(not sym["st_value"] and sym["st_size"] == len(sec.data()), "Chrono extent")
                    found.append((elf, sec))
    result, = found
    return result


def census(build):
    node = q["Image"](q["NODE"])
    obj = prior["objects"](build / "rows")
    e, s = resolve(obj, "status")
    body = s.data()
    slots = {0x64E77B0: DISPLAY, 0x64DF6E8: 0x141E3A0, 0x64E0C10: 0x5C8B150,
             0x64E1158: 0x1628BC0, 0x64E1160: 0x162A760, 0x64E02E0: 0x1688C00,
             0x64E0270: 0x1688A20, 0x64DF6F0: 0x1680500, 0x64DF620: 0x1680CBF,
             0x6405468: 0x434576, 0x64EFA28: 0x5CAD7B0}
    dyn = ELFFile(io.BytesIO(node.data)).get_section_by_name(".rela.dyn")
    require({a: (k, v) for a, k, v in struct.iter_unpack("<QQq", dyn.data()) if a in slots}
            == {a: (8, v) for a, v in slots.items()}, "relative slots")
    drop = ("drop_in_place", 4, DROP)
    plan = [FREE, ("NaiveDateTime", 9, 0x64E77B0), (".Lanon", 2, 0x445EAA),
            ("format_inner", 9, 0x64DF6E8), ("grow_one", 9, 0x64E0C10), FREE,
            drop, RESUME, drop, RESUME]
    row = base["compare"](node, e, s, READ, (710, "status", plan))
    refs = list(relocs(e, s.name))
    require(refs[6][2] == refs[8][2] and "String" in refs[6][2], "drop binding")
    helpers = [base["compare"](node, *resolve(obj, refs[6][2], e), DROP,
                               (124, refs[6][2], [FREE, FREE]))]
    data = {}

    def constant(owner, sym, dest):
        blob = owner.get_section(sym["st_shndx"]).data()
        require(sym["st_value"] == 0 and blob and node.read(dest, len(blob), ".rodata") == blob,
                "constant " + hex(dest))
        data[hex(dest)] = blob.hex()
        return blob

    message = constant(e, refs[2][4], 0x445EAA)
    require(message == b"\x05time=\xc0\x1d before post_only_until_time=\xc0\0", "format template")
    show, part = chrono(build / "rows", refs[1][2])
    helpers.append(base["compare"](node, show, part, DISPLAY, (72, refs[1][2], [
        ("NaiveDate$", 9, 0x64E1158), ("NaiveTime$", 9, 0x64E1160)])))
    write = ("fmt5write", 9, 0x64DF6F0)
    number = ("Display", 9, 0x64E0270)
    fmt = [(527, [("anon", 2, 0x46BFCB), ("Display", 9, 0x64E02E0),
                  ("anon", 2, 0x459860), write, ("anon", 2, 0x6405468),
                  ("panic_bounds_check", 9, 0x64DF620)]),
           (566, [number, ("anon", 2, 0x46C7B8), number, ("anon", 2, 0x46C7A4),
                  number, ("anon", 2, 0x46C7AE), write])]
    for ref, (size, plan), addr in zip(relocs(show, part.name), fmt, [0x1628BC0, 0x162A760], strict=True):
        elf, sec = chrono(build / "rows", ref[2])
        helpers.append(base["compare"](node, elf, sec, addr, (size, ref[2], plan)))
        for r, (_, kind, dest) in zip(relocs(elf, sec.name), plan, strict=True):
            if dest == 0x6405468:
                loc = elf.get_section(r[4]["st_shndx"])
                path, = relocs(elf, loc.name)
                source = elf.get_section(path[4]["st_shndx"]).data().removesuffix(b"\0")
                target = node.read(dest, 24, ".data.rel.ro")
                native = node.read(slots[dest], 67, ".rodata")
                require(path[:2] == (0, 1) and path[3] == 0 and loc.data()[16:] == target[16:]
                        and len(source) == int.from_bytes(loc.data()[8:16], "little")
                        and int.from_bytes(target[8:16], "little") == len(native)
                        and all(x.endswith(b"/src/naive/internals.rs") for x in (source, native)), "location")
                data[hex(dest)] = dict(raw=loc.data().hex(), target=target.hex(),
                                       source_path_sha=sha(source), target_path_sha=sha(native))
            elif kind == 2:
                constant(elf, r[4], dest)
    for item in [row, *helpers]:
        u = item["unwind"]
        padding = "00000000" if item["start"] == hex(DISPLAY) else ""
        require(u["cfi"] == u["target_cfi"] + padding, "CFI")
    require(row["unwind"]["sites"] == [[366, 23, 689, 0], [389, 11, 645, 0], [400, 310, 0, 0]], "landing pads")
    mask = {r["offset"] + j for r in row["fields"] for j in range(4)}
    spans = [a for a, f in node.frames.items() if len(f) == 1 and f[0]["end"] - a == len(body)]
    matches = [a for a in spans if all(i in mask or x == y for i, (x, y) in
                                      enumerate(zip(node.code(a), body, strict=True)))]
    require(matches == [READ], "nonunique reader")
    print("single-start same-size FDEs", len(matches), "/", len(spans))
    controls = {}
    for mode, length in [("inclusive", 714), ("zoned", 710)]:
        owner, alt = resolve(prior["objects"](build / mode), "status")
        require(len(alt.data()) == length, "control length")
        fields = [r[:4] for r in relocs(owner, alt.name)]
        controls[mode] = dict(raw=alt.data().hex(), fields=fields)
        if mode == "zoned":
            diff = [i for i, (x, y) in enumerate(zip(alt.data(), body, strict=True)) if x != y]
            require(diff == [345] and fields[1][1] == 2 and "DateTime" in fields[1][2], "formatter control")
        print(mode, length, "rejected")
    for i in (0x39, 0x5f, 0x106, 0x26c):
        probe = bytearray(body)
        probe[i] ^= 1
        require(i not in mask and base["place"](READ, probe, row["fields"]) != node.code(READ), "mutation")
    row.update(start=READ, end=READ+len(body), label=LABEL, symbol="status", source_offset=0,
               source_body_sha256=row.pop("raw_sha256"), relocations=row.pop("fields"),
               examined=len(spans), matches=list(map(hex, matches)))
    locks = [HERE.parent / "RE-010-i3924-json-struct-variant-fields/harness",
             ROOT / "src/node115-alt-trading-action-serialize"]
    files = [root / file for root in locks for file in ("Cargo.toml", "Cargo.lock")]
    files.extend([HERE / "rows.rs", HERE / "build.sh", HERE.parent / "RE-012-info-margin-rows-115/top.rs",
                  Path(prior["__file__"]), Path(base["__file__"])])
    doc = dict(target_sha256=q["SHA"], records=[row], route=route(node), controls=controls,
               helpers=helpers, constants=data, relative=slots,
               sources={str(p.relative_to(ROOT)): sha(p.read_bytes()) for p in files})
    return (json.dumps(doc, indent=2, sort_keys=True) + "\n").encode(), body


ROOTS = {READ: LABEL}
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
                            source_kind="Rust exchangeStatus projection using Chrono 0.4.38",
                            boundary_basis="Full #115 FDE, exchangeStatus calls, rustc 1.95.0 symbol, CFI and LSDA",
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
