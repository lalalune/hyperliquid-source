"""RE-012 #3921. Compare the complete delegations reader in node #115."""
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
READ, TREE, RING, COLLECT = 0x2B7C2B0, 0x35BDFB0, 0x4551930, 0x23646E0
WINDOW_PREFIX = "node115-info-delegations-reader-"
LABEL = "delegations native token guard, user ring and tree lookup, validator iterator setup"


def route(node):
    table = 0x6442BE0
    elf = ELFFile(io.BytesIO(node.data))
    rel = {a: (k, v) for a, k, v in struct.iter_unpack("<QQq", elf.get_section_by_name(".rela.dyn").data())
           if table <= a < table + 32}
    require(rel == {table: (8, 0x29EC2E0), table + 24: (8, 0x297A330)}, "poll bindings")
    raw = node.read(table, 32, ".data.rel.ro")
    require(struct.unpack("<QQQQ", raw) == (0, 48, 8, 0), "vtable layout")
    ins = {i.address: i for i in node.instructions(0x2981650)}
    load, call = ins[0x29816D2], ins[0x29816EE]
    require(load.mnemonic == "lea" and load.address + load.size + load.disp == table
            and call.mnemonic == "call" and call.op_str == "qword ptr [rax + 0x18]", "poll site")
    edges = []
    for start, dest, sites in [
        (0x297A330, 0x29D17A0, [0x297A398]),
        (0x29D17A0, 0x2A37DC0, [0x29D181A, 0x29D1FBE]),
        (0x2A37DC0, READ, [0x2A37F05, 0x2A380A5]),
        (READ, TREE, [0x2B7C30F]), (READ, RING, [0x2B7C391]), (READ, COLLECT, [0x2B7C496]),
    ]:
        calls = [i for i in node.instructions(start) if i.mnemonic == "call" and i.op_str == hex(dest)]
        require([i.address for i in calls] == sites, "caller chain")
        edges.append(dict(caller=node.frame(start), target=hex(dest),
                          sites={hex(i.address): i.bytes.hex() for i in calls}))
    return dict(edges=edges, table=hex(table), raw=raw.hex(), relative=rel,
                poll=node.read(load.address, call.address + call.size - load.address, ".text").hex(),
                common=base["bindings"](node))


def census(build):
    node = q["Image"](q["NODE"])
    obj = prior["objects"](build / "rows")
    e, s = resolve(obj, "deleg")
    body = s.data()
    slots = {0x642FBC0: 0x43A956, 0x642E318: 0x43A956, 0x64768D8: 0x432B6F, 0x64DF830: 0x1680C10}
    image = ELFFile(io.BytesIO(node.data))
    dyn = image.get_section_by_name(".rela.dyn")
    entries = list(struct.iter_unpack("<QQq", dyn.data()))
    require({a: (k, v) for a, k, v in entries if a in slots}
            == {a: (8, v) for a, v in slots.items()}, "relative slots")
    ix, = [k >> 32 for a, k, v in entries if a == 0x64DFB50 and k & 0xffffffff == 6 and not v]
    require(image.get_section(dyn["sh_link"]).get_symbol(ix).name == "memcmp", "import")
    row = base["compare"](node, e, s, READ, (507, "deleg", [
        ("search_tree", 4, TREE), ("binary_search_by", 4, RING), ("SpecFromIterNested", 4, COLLECT)]))
    refs = list(relocs(e, s.name))
    cmp = ("memcmp", 9, 0x64DFB50)
    helpers = []

    def follow(owner, ref, addr, size, plan):
        elf, part = resolve(obj, ref[2], owner)
        helpers.append(base["compare"](node, elf, part, addr, (size, ref[2], plan)))
        return elf, list(relocs(elf, part.name))

    follow(e, refs[0], TREE, 243, [cmp])
    follow(e, refs[1], RING, 455, [cmp] * 5)
    c, part = resolve(obj, refs[2][2], e)
    calls = list(relocs(c, part.name))
    require(len(part.data()) == 1494 and len(node.code(COLLECT)) == 1484, "collector gap")
    gap = dict(fde=node.frame(COLLECT), raw=part.data().hex(), target=node.code(COLLECT).hex(),
               rela=c.get_section_by_name(".rela" + part.name).data().hex())
    print("collector", hex(COLLECT), len(part.data()), "vs", len(node.code(COLLECT)), "unmatched")
    for addr, sites in [(0x23876E0, [0x7A, 0x3F5]), (0x231E050, [0x342])]:
        require([i.address - COLLECT for i in node.instructions(COLLECT)
                 if i.mnemonic == "call" and i.op_str == hex(addr)] == sites, "collector helper")
    require(calls[0][2] == calls[7][2] and "4next" in calls[0][2] and
            "do_reserve_and_handle" in calls[6][2], "collector refs")
    unwrap = ("unwrap_failed", 9, 0x64DF830)
    it, fields = follow(c, calls[0], 0x23876E0, 538, [
        ("anon", 2, 0x642FBC0), unwrap, ("anon", 2, 0x642E318), unwrap])
    data = {}
    for field, addr in zip(fields[::2], [0x642FBC0, 0x642E318], strict=True):
        loc = it.get_section(field[4]["st_shndx"])
        dest, = relocs(it, loc.name)
        source = it.get_section(dest[4]["st_shndx"]).data().removesuffix(b"\0")
        require(loc.data() == node.read(addr, 24, ".data.rel.ro") and dest[:2] == (0, 1)
                and dest[3] == 0 and source == node.read(slots[addr], 95, ".rodata"), "navigate location")
        data[hex(addr)] = dict(location=loc.data().hex(), file=source.decode())
    alloc, grow = follow(c, calls[6], 0x231E050, 142, [ERROR, ("finish_grow", 4, 0x231DC90), ERROR])
    follow(alloc, grow[1], 0x231DC90, 233, [
        ("_rjem_rallocx", 9, 0x64DF580), ("_rjem_realloc", 9, 0x64DF588),
        ("_rjem_mallocx", 9, 0x64DF590), ALLOC])
    _, table = resolve(obj, calls[1][2], c)
    require(calls[10][2] == calls[12][2], "one bounds location")
    _, loc = resolve(obj, calls[10][2], c)
    require(len(loc.data()) == 24, "probe location")
    gap["token_location"] = loc.data().hex()
    load, = [i for i in node.instructions(COLLECT) if i.address == COLLECT + 0xB0]
    require(load.mnemonic == "lea" and load.address + load.size + load.disp == 0x7CAB68, "precision xref")
    require(table.data() == node.read(0x7CAB68, 2048, ".rodata"), "precision table")
    require(struct.unpack_from("<d", table.data(), 200)[0] != 1e25, "decimal control")
    data["0x7cab68"] = dict(size=len(table.data()), sha256=sha(table.data()), index25=table.data()[200:208].hex())
    for ix, dest in [(4, 0x451210), (5, 0x450170)]:
        sym = calls[ix][4]
        offset = sym["st_value"]
        raw = c.get_section(sym["st_shndx"]).data()[offset:offset+16]
        require(calls[ix][2] == calls[ix+4][2] and raw == node.read(dest, 16, ".rodata"), "u64 conversion")
        data[hex(dest)] = raw.hex()
    spot = node.read(0x64768D8, 24, ".data.rel.ro")
    require(struct.unpack("<QQII", spot) == (0, 19, 119, 33)
            and node.read(0x432B6F, 19, ".rodata") == b"l1/src/spot_meta.rs", "token metadata")
    data["0x64768d8"] = spot.hex()
    for item in [row, *helpers]:
        u = item["unwind"]
        suffix = "00000000" if item["start"] == "0x23876e0" else ""
        require(u["cfi"] == u["target_cfi"] + suffix, "CFI")
    require(not row["unwind"]["sites"], "reader LSDA")
    mask = {r["offset"] + j for r in row["fields"] for j in range(4)}
    spans = [a for a, f in node.frames.items() if len(f) == 1 and f[0]["end"] - a == len(body)]
    matches = [a for a in spans if all(i in mask or x == y for i, (x, y) in
                                      enumerate(zip(node.code(a), body, strict=True)))]
    require(matches == [READ], "nonunique reader")
    print("single-start same-size FDEs", len(matches), "/", len(spans))
    controls = {}
    for mode, length in [("default_limit", 636), ("missing", 492)]:
        owner, alt = resolve(prior["objects"](build / mode), "deleg")
        require(len(alt.data()) == length, "control length")
        controls[mode] = dict(raw=alt.data().hex(), fields=[r[:4] for r in relocs(owner, alt.name)])
        print(mode, length, "rejected")
    for i in (0x15, 0x46, 0xEF, 0x113, 0x17C):
        probe = bytearray(body)
        probe[i] ^= 1
        require(i not in mask and base["place"](READ, probe, row["fields"]) != node.code(READ), "mutation")
    row.update(start=READ, end=READ+len(body), label=LABEL, symbol="deleg", source_offset=0,
               source_body_sha256=row.pop("raw_sha256"), relocations=row.pop("fields"),
               examined=len(spans), matches=list(map(hex, matches)))
    locks = [HERE.parent / "RE-010-i3924-json-struct-variant-fields/harness",
             ROOT / "src/node115-alt-trading-action-serialize"]
    files = [root / file for root in locks for file in ("Cargo.toml", "Cargo.lock")]
    files.extend([HERE / "rows.rs", HERE / "build.sh", HERE.parent / "RE-012-info-margin-rows-115/top.rs",
                  Path(prior["__file__"]), Path(base["__file__"])])
    doc = dict(target_sha256=q["SHA"], records=[row], route=route(node), controls=controls,
               helpers=helpers, constants=data, relative=slots, collector=gap,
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
                            source_kind="Rust delegations projection using Chrono 0.4.38",
                            boundary_basis="Full #115 FDE, delegations calls, rustc 1.95.0 symbol, CFI",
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
