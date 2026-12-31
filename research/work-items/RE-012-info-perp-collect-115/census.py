"""RE-012 #3921. Nonzero-DEX openOrders collection and unwind on #115."""
import argparse
import io
import json
from pathlib import Path
import runpy
import struct

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
dex = runpy.run_path(str(HERE.parent / "RE-012-info-dex-orders-115/census.py"))
base, q, relocs, resolve = (dex[k] for k in ("base", "q", "relocs", "resolve"))
sha, require = q["sha"], q["require"]
ALLOC, ERROR, COPY, RESUME = (base[k] for k in ("ALLOC", "ERROR", "COPY", "RESUME"))
IT, PANIC = dex["IT"], dex["PANIC"]
WINDOW_PREFIX = "node115-info-perp-collect-"
COLLECT, DROP = 0x2351960, 0x230C250
ROOTS = {COLLECT: ("rust-alloc", "Vec collect limited open orders for nonzero DEX"),
         DROP: ("rust-core", "Drop Take over perpetual market FlatMap on unwind")}
NEXT = ("FlatMap", 4, 0x22B5310)
GROW = ("do_reserve_and_handle", 4, 0x231E050)
ITEM = ("ptr32drop_in_place", 4, 0x230AF10)
TAKE = ("adapters..take..Take", 4, DROP)
VECTOR = ("ptr55drop_in_place", 4, 0x23107F0)
PLAN = [NEXT, IT, IT, ERROR, ALLOC, COPY, COPY, NEXT, GROW, IT, IT, IT, PANIC,
        IT, PANIC, ITEM, TAKE, VECTOR, PANIC, ITEM, IT, IT, RESUME, IT, PANIC, PANIC]


def collector(folder):
    obj = dex["prior"]["objects"](folder)
    parent, single = resolve(obj, "single")
    first, chained = [r for r in relocs(parent, single.name) if "SpecFromIterNested" in r[2]]
    owner, sec = resolve(obj, first[2], parent)
    return obj, owner, sec, resolve(obj, chained[2], parent)[1]


def compare(node, elf, sec, va, size, plan, offset):
    row = base["compare"](node, elf, sec, va, (size, sec.name, plan))
    row["exceptions"] = dex["exact_frame"](node, elf, sec, va)
    fields = row.pop("fields")
    mask = {f["offset"]+j for f in fields for j in range(4)}
    spans = sorted(v for v, f in node.frames.items() if len(f) == 1 and f[0]["end"]-v == size)
    raw = sec.data()
    matches = [v for v in spans if all(i in mask or x == y for i, (x, y) in
                                       enumerate(zip(raw, node.code(v), strict=True)))]
    require(matches == [va], "ambiguous masked FDE")
    for i in set(range(size))-mask:
        bad = bytearray(raw)
        bad[i] ^= 1
        require(base["place"](va, bad, fields) != node.code(va), "mutation")
    row.update(start=va, end=va+size, relocations=fields, source_offset=offset,
               source_body_sha256=row.pop("raw_sha256"), matches=matches, candidates=spans,
               mutations=size-len(mask), instructions=len(node.instructions(va)))
    print(len(spans), "candidates, one match,", size-len(mask), "mutations rejected")
    return row


def route(node):
    elf = ELFFile(io.BytesIO(node.data))
    expected = {0x64EFA28: 0x5CAD7B0, PANIC[2]: 0x1680CAB}
    slots = {a: (k, v) for a, k, v in struct.iter_unpack("<QQq", elf.get_section_by_name(".rela.dyn").data())
             if a in expected}
    require(slots == {a: (8, v) for a, v in expected.items()}, "personality and panic slots")
    rows = {i.address: i for va in (dex["READ"], COLLECT, DROP) for i in node.instructions(va)}
    checks = [(0x2C6F41B, "call", hex(COLLECT)), (0x235197E, "je", "0x23519a3"),
              (0x2351992, "call", hex(NEXT[2])), (0x2351A29, "mov", "r12d, 4"),
              (0x2351A4C, "cmp", "rdx, 4"), (0x2351A56, "cmovae", "r12, rdx"),
              (0x2351A5D, "imul", "r15, r12, 0xa8"), (0x2351A71, "jbe", "0x2351a80"),
              (0x2351B6F, "call", hex(NEXT[2])), (0x2351B86, "je", "0x2351c2c"),
              (0x2351C0A, "mov", "ecx, 8"), (0x2351C0F, "mov", "r8d, 0xa8"),
              (0x2351C1D, "call", hex(GROW[2])), (0x2351CDF, "call", hex(DROP)),
              (0x230C262, "call", hex(IT[2])), (0x230C27C, "jmp", hex(IT[2])),
              (0x230C29A, "call", hex(IT[2]))]
    for addr, op, args in checks:
        require((rows[addr].mnemonic, rows[addr].op_str) == (op, args), hex(addr))
    limit = rows[0x2351A64].operands[1].imm
    require(limit == (2**63-1)//168-1, "largest admissible hint")
    amounts = [0, 2, 3, 4, limit, limit+1]
    caps = [max(4, h+1) if h <= limit else None for h in amounts]
    require(caps == [4, 4, 4, 5, limit+1, None], "allocation boundary")
    return dict(checks=checks, hints=amounts, capacities=caps, slots=slots, common=base["bindings"](node))


def census(build):
    node = q["Image"](q["NODE"])
    obj, elf, sec, chained = collector(build / "shared")
    refs = list(relocs(elf, sec.name))
    drop_elf, drop = resolve(obj, refs[16][2], elf)
    first = compare(node, elf, sec, COLLECT, 1010, PLAN, 0)
    second = compare(node, drop_elf, drop, DROP, 93, [IT, IT, IT, RESUME, PANIC], 1010)
    require(all(r[2] == refs[1][2] for r in list(relocs(drop_elf, drop.name))[:3]), "iterator cleanup")
    ctrl = collector(build / "alone")[2]
    require(len(ctrl.data()) == 999 and len(chained.data()) == 600, "control and chained extents")
    helpers = {}
    for i in (0, 1, 8, 15, 17):
        va = PLAN[i][2]
        e, s = resolve(obj, refs[i][2], elf)
        helpers[hex(va)] = dict(frame=node.frame(va), target=sha(node.code(va)), raw=s.data().hex(),
                                size=len(s.data()), fields=[r[:4] for r in relocs(e, s.name)])
    free = base["FREE"]
    item_plan = [free, free, ITEM, free, free, ITEM, RESUME, free, free, RESUME, PANIC]
    # The linked iterator uses another copy of the same drop template.
    # Its children still point to ITEM. Do not demand a single placement
    # for the object symbol or credit either of these preexisting windows.
    uncredited = []
    for i, dest, size, plan in [
        (15, ITEM[2], 297, item_plan),
        (15, 0x277FC00, 297, item_plan),
        (1, IT[2], 194, [("ptr32drop_in_place", 4, 0x277FC00), free] * 2 + [RESUME, PANIC]),
        (17, VECTOR[2], 194, [ITEM, free, ITEM, free, RESUME, PANIC]),
    ]:
        e, s = resolve(obj, refs[i][2], elf)
        uncredited.append(base["compare"](node, e, s, dest, (size, s.name, plan)))
    src = HERE.parent / "RE-012-info-dex-orders-115"
    lock = HERE.parent / "RE-015-node115-info-api-identity-batch-10/harness"
    files = [HERE/"build.sh", HERE/"reserve.rs", lock/"Cargo.toml", lock/"Cargo.lock",
             src/"rows.rs", src/"clearinghouses.rs", src/"perp_dex.rs", src/"census.py",
             HERE.parent/"RE-012-info-margin-rows-115/top.rs",
             HERE.parent/"RE-007-node115-dex-registry-limits/probe/support/src/lib.rs",
             Path(base["__file__"]), Path(dex["prior"]["__file__"])]
    doc = dict(target_sha256=q["SHA"], records=[first, second], route=route(node),
               control=ctrl.data().hex(), helpers=helpers, uncredited=uncredited,
               chained_gap=dict(raw=chained.data().hex(), frame=node.frame(0x2379B70)),
               sources={str(f.relative_to(ROOT)): sha(f.read_bytes()) for f in files})
    return (json.dumps(doc, indent=2, sort_keys=True)+"\n").encode(), sec.data()+drop.data()


def build_delta(records, bodies_sha, census_sha):
    path = HERE.relative_to(ROOT).as_posix()
    evidence, source = path + "/census.json", path + "/bodies.bin"
    windows = []
    for i, (va, row) in enumerate(zip(ROOTS, records, strict=True)):
        require(row["start"] == va and row["matches"] == [va], "registration")
        dep, label = ROOTS[va]
        windows.append(dict(id=WINDOW_PREFIX + format(va, "x"), component="info-api", dependency=dep,
                            label=label, target="node115", start=va, end=row["end"], evidence=evidence,
                            target_body_sha256=row["target_sha256"],
                            source_kind="Rust 1.95.0 sysroot instantiated for openOrders",
                            boundary_basis="Full #115 FDE, post-ThinLTO symbol, CIE, CFI, LSDA and caller",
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
