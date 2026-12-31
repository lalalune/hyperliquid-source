"""RE-012 #3921. Static comparison of five Info API vector cleanup paths."""
import argparse
import io
import json
from pathlib import Path
import runpy
import struct

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
READER = HERE.parent / "RE-012-info-subaccount-cleanup-115/census.py"
R = runpy.run_path(str(READER))
Q, Image, sha, require = R["Q"], R["Image"], R["sha"], R["require"]
WINDOW_PREFIX = "node115-info-response-vectors-"
SLOT, ROW = 0x64DF4A0, 0x2311400
# Only unallocated spot layouts receive credit. Peer addresses exercise the same
# source object at a different placement. Other query roles have prior owners.
ROLES = [
    ("SpotMeta", "spotMeta", 0x2A49610, [0x29EF790]),
    ("Status", "exchangeStatus", 0x2A42A60, [0x29E4A60, 0x29F1D40]),
    ("Timed<Vec<Leading>>", "leadingVaults", 0x2A55B20, [0x29E7670]),
    ("Timed<Vec<Agent>>", "extraAgents", 0x2A4F580, [0x29E8FF0]),
    ("Timed<Deployment>", "spotDeployState", 0x2A5B8C0, [0x29E8250]),
    ("Deployment", "spotDeployState", 0x2A5B8C0, [0x29E3E60, 0x29F13E0]),
    ("Vec<Row>", "spotDeployState", 0x2A5B8C0, [0x2AC7EE0, 0x2315400]),
    ("Row", "spotDeployState", None, [ROW]),
    ("Timed<Status>", "exchangeStatus", 0x2A42A60, [0x29E84B0]),
    ("Vec<Leading>", "leadingVaults", 0x2A55B20, [0x29E2E40, 0x29EF560]),
    ("Vec<Agent>", "extraAgents", 0x2A4F580, [0x29E57C0, 0x29F2D40]),
]
PRIMARY = {0x29EF790, 0x29E8250, 0x29E3E60, 0x2AC7EE0, ROW}


def incoming(node, caller, va):
    edges = {}
    if va == 0x2315400:
        caller = 0x2379DC0
    for address in ([caller] if caller else [0x29E8250, 0x29E3E60, 0x29F13E0, 0x2AC7EE0, 0x2315400, 0x2379DC0]):
        sites = [hex(i.address) for i in node.instructions(address)
                 if i.mnemonic == "call" and i.operands[0].type == Q["capstone"].CS_OP_IMM
                 and Q["direct"](i) == va]
        require(sites, f"missing edge from {address:#x} to {va:#x}")
        edges[hex(address)] = sites
    return edges


def objects(build):
    path, = (build / "release/deps").glob("info_vectors-*.info_vectors.*.rcgu.o")
    elf = ELFFile(io.BytesIO(path.read_bytes()))
    result = {}
    for s in elf.get_section_by_name(".symtab").iter_symbols():
        if s["st_info"]["type"] != "STT_FUNC" or "drop_in_place" not in s.name:
            continue
        section = elf.get_section(s["st_shndx"])
        require(s["st_value"] == 0 and s["st_size"] == section["sh_size"], "section extent")
        rel = elf.get_section_by_name(".rela" + section.name)
        fields = []
        for r in rel.iter_relocations():
            sym = elf.get_section(rel["sh_link"]).get_symbol(r["r_info_sym"])
            name = sym.name or elf.get_section(sym["st_shndx"]).name.removeprefix(".text.")
            fields.append(dict(offset=r["r_offset"], kind=r["r_info_type"], width=4,
                               addend=r["r_addend"], symbol=name))
        role = s.name.split("drop_in_place$LT$")[1].split("$GT$17h")[0]
        role = role.replace("info_vectors..", "").replace("alloc..vec..", "")
        role = role.replace("$LT$", "<").replace("$GT$", ">")
        require(role not in result, "duplicate symbol")
        result[role] = s.name, section.data(), fields
    return result


def census(build):
    node = Image(Q["NODE"])
    rela = ELFFile(io.BytesIO(node.data)).get_section_by_name(".rela.dyn").data()
    slot, = [(info, addend) for va, info, addend in struct.iter_unpack("<QQq", rela) if va == SLOT]
    require(slot == (8, 0x635DE30), "allocator RELATIVE")
    node.read(slot[1], 1, ".text")
    model = Image(build / "release/info_vectors")
    syms = ELFFile(io.BytesIO(model.data)).get_section_by_name(".symtab")
    linked = {s.name: s["st_value"] for s in syms.iter_symbols()}
    objs = objects(build)
    targets = {"_rjem_sdallocx": (9, SLOT), objs["Row"][0]: (4, ROW)}
    records, peers, blob = [], [], bytearray()
    for role, query, caller, addresses in ROLES:
        symbol, code, fields = objs[role]
        src = linked[symbol]
        require(len(code) == len(model.code(src)), "linked symbol extent")
        destinations = []
        for f in fields:
            kind, dest = targets[f["symbol"]]
            require(f["kind"] == kind, "relocation kind")
            destinations.append(dest)
        for va in addresses:
            node.instructions(va)
            actual = node.code(va)
            placed = R["place"](code, fields, va, destinations)
            require(placed == actual, f"placed body {va:#x}")
            require(placed != node.read(va+1, len(code), ".text"), "boundary shift")
            for i in range(len(fields)):
                wrong = destinations.copy()
                wrong[i] += 1
                require(R["place"](code, fields, va, wrong) != actual, "bad reference")
            for i in range(len(code)):
                bad = bytearray(placed)
                bad[i] ^= 1
                require(bad != actual, "body corruption")
            cfi, other = node.cfi(va), model.cfi(src)
            require(cfi == other, f"CFI {va:#x}")
            require(node.frame(va)["lsda"] is None and model.frame(src)["lsda"] is None, "LSDA")
            row = dict(label=f"{query} cleanup {role}", frame=node.frame(va), symbol=symbol,
                       xrefs=incoming(node, caller, va), compiler_hex=code.hex(),
                       target_sha256=sha(actual), linked_sha256=sha(placed), fields=fields,
                       destinations=[hex(t) for t in destinations],
                       unplaced=Q["compare"](code, actual, fields),
                       cfi_hex=cfi.hex(), compiler_cfi=other.hex())
            if va in PRIMARY:
                row.update(offset=len(blob))
                records.append(row)
                blob.extend(placed)
            else:
                peers.append(row)
    # Identical-size bodies with distinct capacity offsets must not alias.
    controls = {}
    for va, wrong in [(0x29E8250, "Deployment"), (0x29E4A60, "Timed<Status>")]:
        _, code, fields = objs[wrong]
        raw = R["place"](code, fields, va, [targets[f["symbol"]][1] for f in fields])
        actual = node.code(va)
        require(len(raw) == len(actual) and raw != actual, "wrong layout accepted")
        controls[hex(va)] = dict(role=wrong, differences=[
            i for i, (x, y) in enumerate(zip(raw, actual)) if x != y])
    doc = dict(target_sha256=Q["SHA"], records=records, peers=peers, controls=controls,
               allocator_slot=hex(SLOT), allocator_relative=hex(slot[1]),
               readers={p.parent.name: sha(p.read_bytes()) for p in [READER, R["BASE"]/"census.py"]},
               sources={s: sha((HERE/s).read_bytes()) for s in ("Cargo.lock", "Cargo.toml", "src/main.rs")})
    return json.dumps(doc, indent=2, sort_keys=True) + "\n", bytes(blob)


def build_delta(records, bodies_sha, census_sha):
    path = HERE.relative_to(Q["ROOT"]).as_posix()
    evidence, source = path + "/census.json", path + "/bodies.bin"
    windows = []
    for r in records:
        f = r["frame"]
        # Existing dependency and Info API registrations own these two extents.
        if f["start"] in (0x29E8250, 0x29EF790):
            continue
        windows.append(dict(id=WINDOW_PREFIX + format(f["start"], "x"), component="info-api",
                            label=r["label"], target="node115", start=f["start"], end=f["end"],
                            target_body_sha256=r["target_sha256"], evidence=evidence,
                            source_kind="first-party clean-room rebuild",
                            boundary_basis="Complete #115 FDE, decoded cleanup calls, rustc 1.95.0 symbol and CFI",
                            source=dict(path=source, encoding="binary", offset=r["offset"],
                                        body_sha256=r["linked_sha256"])))
    return dict(windows=windows, evidence_sha256={source: bodies_sha, evidence: census_sha})


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("build", type=Path)
    ap.add_argument("--write", action="store_true")
    args = ap.parse_args()
    report, bodies = census(args.build)
    for name, content in [("census.json", report.encode()), ("bodies.bin", bodies)]:
        if args.write:
            (HERE / name).write_bytes(content)
        require((HERE / name).read_bytes() == content, "replay drift: " + name)
        print(name, sha(content))
    doc = json.loads(report)
    print("node115", Q["SHA"])
    for key in ("records", "peers"):
        rows = doc[key]
        print(key, len(rows), "unplaced equal", sum(r["unplaced"]["raw_equal_bytes"] for r in rows),
              "fields", sum(len(r["fields"]) for r in rows),
              "placed equal", sum(r["unplaced"]["bytes"] for r in rows))
        for r in rows:
            print(hex(r["frame"]["start"]), r["label"], r["unplaced"]["raw_equal_bytes"],
                  len(r["fields"]), r["unplaced"]["bytes"])
    print("Wrong layout differences", doc["controls"])
