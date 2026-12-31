"""RE-012 #3921. Rebuild the resting and trigger order renderers for #115."""
import argparse
import io
import json
from pathlib import Path
import re
import runpy
import struct

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
PERP = HERE.parent / "RE-006-i3915-perp-rows"
SPOT = HERE.parent / "RE-006-i3915-slab-row"
# Reuse MIT RE-006 object extraction, frame relocation and slot assignments.
slab = runpy.run_path(str(SPOT / "compare_row.py"))
text = slab["text"]
base = runpy.run_path(str(HERE.parent / "RE-012-info-annotation-collector-115/compare.py"))
q = base["q"]
require, sha = q["require"], q["sha"]
WINDOW_PREFIX = "node115-info-order-slab-"
ROOTS = {
    0x23DB9B0: ("perp", 1237, 0x234E5F0, 0x2427800, 0x2427B93, 0x2367170, [0x23672FB, 0x23677DE]),
    0x23DBE90: ("spot", 1611, 0x236A2E0, 0x2427470, 0x24277C3, 0x2362850, [0x236299B, 0x2362E5E]),
    0x23DE9F0: ("perp", 1401, 0x234E5F0, 0x2427800, 0x2427B36, 0x2367170, [0x236723B, 0x2367583]),
    0x23DE360: ("spot", 1671, 0x236A2E0, 0x2427470, 0x2427795, 0x2362850, [0x236290B, 0x2362C1A]),
}
MODES = {
    0x23DB9B0: ("distinct", "shared", -7),
    0x23DBE90: ("distinct", "shared", -7),
    0x23DE9F0: ("copied", "borrowed", -12),
    0x23DE360: ("temporary", "named", 6),
}
ROLES = {
    "spot_trigger": """lookup at char hash char integer join format hi bias sizes alloc last purr prices
                       below above hi bias str amount template format prices children kind hi bias token unwrap
                       token unwrap token unwrap spot1 bounds diff sub diff sub error vector abort resume
                       free free resume""".split(),
    "perp_trigger": """alloc memcpy hi bias sizes prices below above hi bias str amount template format children
                  kind hi bias market unwrap market unwrap diff sub diff sub error vector abort free free resume""".split(),
    "perp": """alloc memcpy prices hi bias sizes alloc alloc children kind hi bias sizes hi bias
               market unwrap diff sub error error vector abort free free resume""".split(),
    "spot": """lookup at char hash char integer join format prices hi bias sizes alloc alloc children
               kind hi bias sizes hi bias alloc last purr token unwrap token unwrap spot1 bounds
               diff sub error error free vector free abort free resume""".split(),
}
DATA = dict(slab["DATA"], below=(0x5ED71E, 5), above=(0x5ED723, 5), template=(0x43697B, 12),
            prices=(0x5ED748, 2048), sizes=(0x60D448, 2048))
# Location fields are bindings by role. Original and probe paths and coordinates differ.
LOC = {
    "perp": {"market": (0x64768A8, 163, 38, 56, 24), "diff": (0x6478258, 287, 28, 78, 15)},
    "spot_trigger": {"spot1": (0x6492F08, 590, 25, 62, 24), "token": (0x64768D8, 119, 33, 89, 25),
                     "diff": (0x6476A30, 1055, 9, 105, 15)},
    "spot": {"spot1": (0x6492F08, 590, 25, 60, 24), "token": (0x64768D8, 119, 33, 87, 25),
             "diff": (0x6476A30, 1055, 9, 101, 15)},
}


def objects(folder, trigger):
    prefix = ("trigger.trigger.", "trigger.amount.") if trigger else ("slab.slab.",)
    files = [ELFFile(io.BytesIO(p.read_bytes())) for p in sorted(folder.glob("*.rcgu.o"))
             if p.name.startswith(prefix)]
    (elf, sym), = [(o, z) for o in files for z in text.symbols(o).iter_symbols()
                if z["st_info"]["type"] == "STT_FUNC" and isinstance(z["st_shndx"], int)
                and ("6normal17" in z.name if trigger else z.name == "slab")]
    sec = elf.get_section(sym["st_shndx"])
    require(sec.name == ".text."+sym.name and sym["st_value"] == 0 and sec.data_size == sym["st_size"],
            "whole function")
    return files, elf, sym, sec.data()


def fields(node, refs, files, elf, addr, sym):
    market, _, collector, *_ = ROOTS[addr]
    key = market + ("_trigger" if MODES[addr][0] != "distinct" else "")
    links = dict(slab["LINKS"], str=("$$RF$T$", 2, 0x24A7C50),
                 children=("8children", 4, collector), vector=("drop_in_place", 4, 0x24391C0))
    data, gaps, rows = {}, {}, []
    section = elf.get_section(sym["st_shndx"])
    rel = elf.get_section_by_name(".rela"+section.name)
    require(rel["sh_info"] == sym["st_shndx"], "RELA owner")
    for r, role in zip(rel.iter_relocations(), ROLES[key], strict=True):
        sym = text.symbols(elf).get_symbol(r["r_info_sym"])
        symbol = text.name_of(elf, sym)
        if role in links:
            fragment, kind, dest, *slot = links[role]
            require(fragment in symbol, "callee "+role)
            if slot:
                require(refs[dest] == slot[0], role)
                node.frame(slot[0])
            elif role not in ("resume", "memcpy"):
                node.frame(dest)
            if role == "str":
                owner, z = text.definition(files, elf, sym)
                sec = owner.get_section(z["st_shndx"])
                jump, = owner.get_section_by_name(".rela"+sec.name).iter_relocations()
                fragment, typ, got, pad = links["pad"]
                require(fragment in text.symbols(owner).get_symbol(jump["r_info_sym"]).name
                        and (jump["r_offset"], jump["r_info_type"], jump["r_addend"]) == (15, typ, -4)
                        and refs[got] == pad and sec.data_size == 19, "Display for &str")
                require(place(dest, sec.data(), [dict(offset=15, base=got, addend=-4)]) == node.code(dest),
                        "Display placement")
                gaps[role] = dict(raw=sec.data().hex(), target=dest, got=got, pad=pad,
                                  target_sha256=sha(node.code(dest)))
            if role in ("children", "vector"):
                owner, z = text.definition(files, elf, sym)
                body = owner.get_section(z["st_shndx"]).data()
                require(len(body) == (6 if role == "children" else 92), "local helper")
                gaps[role] = dict(raw=body.hex(), target=dest, extent=len(node.code(dest)),
                                  target_sha256=sha(node.code(dest)))
        elif role in DATA:
            kind = 2
            dest, length = DATA[role]
            owner, z = text.definition(files, elf, sym)
            start = z["st_value"] + r["r_addend"] + 4
            blob = owner.get_section(z["st_shndx"]).data()[start:start+length]
            require(blob == node.read(dest, length, ".rodata"), role)
            if role in ("prices", "sizes"):
                require(role.upper() in symbol, "scale identity")
            data[role] = dict(address=dest, size=length, sha256=sha(blob))
        else:
            kind = 2
            dest, line, col, src_line, src_col = LOC.get(key, LOC[market])[role]
            length, l, c = struct.unpack("<QII", node.read(dest+8, 16, ".data.rel.ro"))
            path = node.read(refs[dest], length, ".rodata").decode()
            source, x, y = text.source_location(files, elf, sym)
            require((path, l, c) == (f"l1/src/{market}_meta.rs", line, col) and
                    (Path(source).name, x, y) == ("market.rs" if market == "perp" else "trigger.rs" if key == "spot_trigger" else "slab.rs",
                                                  src_line, src_col), "Location "+role)
            data[role] = dict(address=dest, target=[path, line, col], source=[Path(source).name, x, y])
        addend = 4 if role == "last" else -4
        require(r["r_info_type"] == kind and r["r_addend"] == addend, "RELA "+role)
        rows.append(dict(offset=r["r_offset"], width=4, kind=kind, role=role, symbol=text.stable(symbol),
                         addend=addend, base=dest-4-addend, dest=dest))
    require(data["prices"]["sha256"] == data["sizes"]["sha256"], "scale values")
    return rows, data, gaps


def place(addr, raw, rows):
    out = bytearray(raw)
    for r in rows:
        off = r["offset"]
        require(out[off:off+4] == bytes(4), "object placeholder")
        struct.pack_into("<i", out, off, r["base"]+r["addend"]-addr-off)
    return bytes(out)


def xrefs(node, segment, refs, addr):
    # Exhaust all E8 candidates, then verify instruction boundaries in the enclosing FDE.
    blob, start = segment.data(), segment["sh_addr"]
    sites = [start+m.start() for m in re.finditer(b"\xe8", blob) if m.start()+5 <= len(blob)
             and start+m.start()+5+struct.unpack_from("<i", blob, m.start()+1)[0] == addr]
    expected = {
        0x23DB9B0: [(0x22EF4C0, 0x22EF6E0), (0x2367170, 0x23672FB), (0x2367170, 0x23677DE),
                    (0x23CE3E0, 0x23CFCD0), (0x23DAFD0, 0x23DB463), (0x23EBEA0, 0x23EEDB6),
                    (0x2427800, 0x2427B93)],
        0x23DBE90: [(0x22EF790, 0x22EF9B0), (0x2362850, 0x236299B), (0x2362850, 0x2362E5E),
                    (0x23D0600, 0x23D1E84), (0x23DA5F0, 0x23DAA83), (0x23F0A80, 0x23F3E2B),
                    (0x2427470, 0x24277C3)],
        0x23DE9F0: [(0x2367170, 0x236723B), (0x2367170, 0x2367583), (0x23CE3E0, 0x23CF3BB),
                    (0x23DAFD0, 0x23DB6F5), (0x23DCD80, 0x23DD49E), (0x23E0EF0, 0x23E130E),
                    (0x2427800, 0x2427B36)],
        0x23DE360: [(0x23DA5F0, 0x23DAD15), (0x23E02C0, 0x23E02F0)],
    }[addr]
    require(sites == [site for _, site in expected], "direct caller set")
    for caller, site in expected:
        call, = [i for i in node.instructions(caller) if i.address == site]
        require((call.mnemonic, call.op_str) == ("call", hex(addr)), hex(site))
    return dict(direct=expected, relative=[a for a, dest in refs.items() if dest == addr])


def check(node, refs, build, addr, offset):
    name, size, children, callback, site, market, sites = ROOTS[addr]
    mode, control_mode, delta = MODES[addr]
    trigger = mode != "distinct"
    files, elf, sym, raw = objects(build/name/mode, trigger)
    control = objects(build/name/control_mode, trigger)[3]
    entry = node.frame(addr)
    target = node.code(addr)
    require(len(target) == len(raw) == size and len(control) == size+delta, "extent")
    rows, data, gaps = fields(node, refs, files, elf, addr, sym)
    operands = {}
    for i in node.instructions(addr):
        if "rip" in i.op_str:
            operands[i.address-addr+i.disp_offset] = i.address+i.size+i.disp
        if i.mnemonic == "call" and i.imm_size == 4:
            operands[i.address-addr+i.imm_offset] = i.operands[0].imm
    require(operands == {r["offset"]: r["dest"] for r in rows}, "instruction fields")
    require(place(addr, raw, rows) == target, "full placement")
    stats = text.byte_progress.compare(raw, target, rows)
    require(stats["relocation_qualified"], "residual")
    mask = {r["offset"]+i for r in rows for i in range(4)}
    candidates = sorted(a for a, frames in node.frames.items() if len(frames) == 1 and frames[0]["end"]-a == size)
    matches = [a for a in candidates if all(i in mask or x == y for i, (x, y)
                                           in enumerate(zip(raw, node.code(a), strict=True)))]
    require([a for a in matches if place(a, raw, rows) == node.code(a)] == [addr], "unique placement")
    for i in set(range(size))-mask:
        bad = bytearray(raw)
        bad[i] ^= 1
        require(place(addr, bad, rows) != target, "corruption")
    for i, r in enumerate(rows):
        change = r["base"]+1
        if r["role"] in ("sizes", "prices"):
            change = DATA["sizes" if r["role"] == "prices" else "prices"][0]
        bad = rows[:i]+[dict(r, base=change)]+rows[i+1:]
        require(place(addr, raw, bad) != target, "placement control")
    cie, fde, lsda = text.frame_parts(elf, sym["st_shndx"])
    head, linked = text.linked_frame(cie, fde, entry, 0x64EFA28)
    original = node.read(entry["fde"], 84, ".eh_frame")
    require(len(linked) == (84 if trigger else 88), "object FDE width")
    require(refs[0x64EFA28] == 0x5CAD7B0 and head == node.read(entry["cie"], len(head), ".eh_frame")
            and struct.unpack_from("<I", original)[0] == 80
            and linked[4:] == original[4:] + bytes(len(linked)-84), "CFI and terminal padding")
    require(lsda == node.read(entry["lsda"], len(lsda), ".gcc_except_table"), "LSDA")
    edges = []
    root = 0x23E02C0 if addr == 0x23DE360 else addr
    branches = [(market, root, sites), (callback, root, [site]),
                (children, callback, [children+0x56, children+0x108])]
    if root != addr:
        branches.append((root, addr, [0x23E02F0]))
        ins = {i.address: (i.mnemonic, i.op_str) for i in node.instructions(root)}
        require(ins[0x23E02DD] == ("cmp", "rax, 2") and ins[0x23E02E1] == ("jne", "0x23e02fa")
                and ins[0x23E02E3] == ("add", "r14, 8"), "spot tag")
    for caller, dest, expected in branches:
        calls = [i for i in node.instructions(caller) if i.mnemonic == "call" and i.op_str == hex(dest)]
        require([i.address for i in calls] == expected, "recursive edges")
        edges.extend(dict(caller=caller, site=i.address, raw=i.bytes.hex(), dest=dest) for i in calls)
    print(hex(addr), "raw", stats["raw_equal_bytes"], "/", size, "fields", len(rows), "placed", size,
          "masked", list(map(hex, matches)), "of", len(candidates), "control", len(control), "LSDA", len(lsda))
    return dict(start=addr, end=addr+size, source_offset=offset, source_body_sha256=sha(raw),
                target_sha256=sha(target), stats=stats, relocations=rows, data=data, gaps=gaps, edges=edges,
                frame=entry, cie=head.hex(), object_fde=fde.hex(), placed_fde=linked.hex(), target_fde=original.hex(),
                lsda=lsda.hex(), sites=node.sites(addr)[0], candidates=candidates, masked=matches,
                placed_matches=[addr], control=control.hex(), instructions=len(node.instructions(addr)),
                mutations=size-len(mask)), raw


def census(build):
    node = q["Image"](q["NODE"])
    elf = ELFFile(io.BytesIO(node.data))
    refs = {a: v for a, k, v in struct.iter_unpack("<QQq", elf.get_section_by_name(".rela.dyn").data()) if k == 8}
    records, bodies = [], bytearray()
    for addr in ROOTS:
        row, raw = check(node, refs, build, addr, len(bodies))
        row["xrefs"] = xrefs(node, elf.get_section_by_name(".text"), refs, addr)
        records.append(row)
        bodies.extend(raw)
    paths = [HERE/"build.sh", SPOT/"slab.rs", SPOT/"compare_row.py", Path(text.__file__),
             HERE.parent/"RE-006-i3915-children/verify.py", Path(base["__file__"]), Path(q["__file__"])]
    paths.append(HERE.parent/"RE-006-i3915-trigger-row/trigger.rs")
    paths.append(HERE.parent/"RE-006-i3915-trailing-text/amount.rs")
    paths.extend(PERP/f for f in ("trigger.rs", "slab.rs", "market.rs", "row.rs", "children.rs"))
    doc = dict(target_sha256=q["SHA"], records=records, bindings=base["bindings"](node),
               sources={str(p.relative_to(ROOT)): sha(p.read_bytes()) for p in paths})
    return (json.dumps(doc, indent=2, sort_keys=True)+"\n").encode(), bytes(bodies)


def build_delta(records, bodies_sha, census_sha):
    path = HERE.relative_to(ROOT).as_posix()
    evidence, source = path + "/census.json", path + "/bodies.bin"
    windows = []
    for i, (va, row) in enumerate(zip(ROOTS, records, strict=True)):
        require(row["start"] == va and row["placed_matches"] == [va], "registration")
        windows.append(dict(id=WINDOW_PREFIX + format(va, "x"), component="orderbook",
                            label=("Shared " + ROOTS[va][0] + " trigger order row rendering (orderbook, risk and openOrders callers)"
                                   if MODES[va][0] != "distinct" else
                                   "Shared resting order and priority row rendering for " + ROOTS[va][0] + " market (orderbook, risk and openOrders callers)"),
                            target="node115", start=va, end=row["end"], evidence=evidence,
                            target_body_sha256=row["target_sha256"],
                            source_kind="Independent Rust market projection",
                            boundary_basis="Full #115 FDE, rustc 1.95.0 STT_FUNC, caller and collector edges",
                            source=dict(path=source, encoding="binary", offset=row["source_offset"],
                                        body_sha256=row["source_body_sha256"]),
                            relocations=dict(path=evidence, pointer=["records", i, "relocations"])))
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
