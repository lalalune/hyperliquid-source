"""RE-012 #3921. Static openOrders per-market projections for node #115."""
import argparse
import io
import json
from pathlib import Path
import runpy
import struct

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
base = runpy.run_path(str(HERE.parent / "RE-012-info-annotation-collector-115/compare.py"))
q, timing = base["q"], base["timing"]
sha, require = q["sha"], q["require"]
WINDOW_PREFIX = "node115-info-order-markets-"
PERP, SPOT, SEARCH = 0x23D3510, 0x23D3800, 0x24C6EA0
ROOTS = {
    PERP: ("perp", 0x2367170, 2152, 0x22B5310, [0x22B53BB, 0x22B5452]),
    SPOT: ("spot", 0x2362850, 2056, 0x229AC90, [0x229ADE0, 0x229AE9C]),
}
CMP = ("memcmp", 9, 0x64DFB50)


def section(elf, tag, length):
    symbol, = [s for s in elf.get_section_by_name(".symtab").iter_symbols()
               if s["st_info"]["type"] == "STT_FUNC" and s["st_size"] and
               (s.name == tag or tag in s.name and tag.endswith("17"))]
    sec = elf.get_section(symbol["st_shndx"])
    require(symbol["st_value"] == 0 and symbol["st_size"] == sec["sh_size"] == length,
            "whole symbol " + tag)
    return sec


def compare(node, elf, sec, va, plan):
    record = base["compare"](node, elf, sec, va, (sec["sh_size"], sec.name, plan))
    frame = record["fde"]
    raw = elf.get_section_by_name(".eh_frame").data()
    cie = raw[:24]
    require(cie == node.read(frame["cie"], 24, ".eh_frame") and frame["cie"] == 0xCA6ED8,
            "shared CIE")
    pc, = [r[0] for r in timing["relocations"](elf, ".eh_frame") if r[2] == sec.name]
    require(struct.unpack_from("<II", raw, pc-4) == (pc-4, 0), "object FDE references")
    fde = frame["fde"]
    require(struct.unpack("<IiI", node.read(fde+4, 12, ".eh_frame")) ==
            (fde+4-frame["cie"], va-fde-8, len(sec.data())), "linked FDE references")
    record["cie"] = cie.hex()
    record["instructions"] = len(node.instructions(va))
    return record


def collector(node, dest):
    # Check how the first read in each collector consumes the two cursors.
    routes = {
        0x2367170: (0x2367282, 0x236727a, 0x23672db, 0x23672c0, 0x23672ef,
                    [(0x23671ea, 0x2389d20), (0x236723b, 0x23de9f0), (0x2367264, 0x23ddd90),
                     (0x236728f, 0x2386c70), (0x23672c3, 0x2386c70), (0x23672fb, 0x23db9b0)]),
        0x2362850: (0x2362929, 0x2362921, 0x236297b, 0x2362960, 0x236298f,
                    [(0x23628c7, 0x2389d20), (0x236290b, 0x23e02c0),
                     (0x2362936, 0x2386c70), (0x2362963, 0x2386c70), (0x236299b, 0x23dbe90)]),
    }
    active, clear, bound, skip, tag, edges = routes[dest]
    ins = {i.address: i for i in node.instructions(dest)}
    require([(i.address, q["direct"](i)) for i in ins.values()
             if i.mnemonic == "call" and i.address <= edges[-1][0]] == edges, "projection edges")
    anchors = [(dest+0x18, "mov", "rax, qword ptr [rsi + 0x58]"),
               (dest+0x1c, "cmp", "rax, 3"), (dest+0x25, "je", hex(active)),
               (dest+0x2b, "cmp", "eax, 2"), (dest+0x5f, "lea", "rdx, [rax + 0xe0]"),
               (clear, "mov", "qword ptr [r12], 3"), (active, "cmp", "dword ptr [r15], 2"),
               (bound-7, "cmp", "rax, qword ptr [rsi + 0x90]"), (bound, "jae", hex(skip)),
               (tag-11, "imul", "rax, rax, 0x110"), (tag-4, "cmp", "dword ptr [rdx + rax], 2"),
               (tag, "je", hex(skip))]
    if dest == 0x2367170:
        anchors += [(0x2367225, "cmp", "dword ptr [rdx], 2"),
                    (0x2367228, "jne", "0x2367252"), (0x2367248, "neg", "rax"),
                    (0x236724b, "jo", hex(clear)), (0x2367271, "neg", "rax"),
                    (0x2367274, "jno", "0x2367370")]
    else:
        anchors += [(0x2362918, "neg", "rax"), (0x236291b, "jno", "0x2362a10")]
    require(ins[clear-6].address + ins[clear-6].size == clear, "sentinel fallthrough")
    for addr, mnemonic, operands in anchors:
        require((ins[addr].mnemonic, ins[addr].op_str) == (mnemonic, operands), hex(addr))
    return dict(edges=edges, anchors=anchors, first_read=node.code(dest)[:edges[-1][0]+5-dest].hex())


def census(build):
    node = q["Image"](q["NODE"])
    target = ELFFile(io.BytesIO(node.data))
    table = target.get_section_by_name(".rela.dyn")
    sym, = [k >> 32 for a, k, v in struct.iter_unpack("<QQq", table.data())
            if a == CMP[2] and k & 0xffffffff == 6 and v == 0]
    require(target.get_section(table["sh_link"]).get_symbol(sym).name == "memcmp", "GLOB_DAT")
    elf = ELFFile(io.BytesIO((build / "pair.o").read_bytes()))
    control = ELFFile(io.BytesIO((build / "control.o").read_bytes()))
    search = section(elf, "6search17", 455)
    helper = compare(node, elf, search, SEARCH, [CMP] * 5)
    candidates = sorted(a for a, f in node.frames.items() if len(f) == 1 and f[0]["end"]-a == 749)
    records, gaps, controls = [], {}, {}
    for va, (tag, dest, size, caller, sites) in ROOTS.items():
        calls = [i for i in node.instructions(caller) if i.mnemonic == "call" and i.op_str == hex(va)]
        require([i.address for i in calls] == sites, "market xrefs")
        sec = section(elf, tag, 749)
        stub = section(elf, "12collect_" + tag + "17", 6)
        plan = [CMP, (search.name, 4, SEARCH), (stub.name, 4, dest)]
        row = compare(node, elf, sec, va, plan)
        fields = row.pop("fields")
        raw = sec.data()
        mask = {f["offset"]+i for f in fields for i in range(4)}
        ins = node.instructions(va)
        require([(i.address-va, i.op_str) for i in ins if i.mnemonic == "call"] ==
                [(0xa1, "rbx"), (0x11a, hex(SEARCH)), (0x2d3, hex(dest))], "calls")
        require([(i.address-va+i.disp_offset, i.address+i.size+i.disp)
                 for i in ins if "rip" in i.op_str] == [(0x5c, CMP[2])], "GOT")
        require([(i.address-va, i.op_str) for i in ins if i.mnemonic == "jae"] ==
                [(0x12b, hex(va+0x18c))], "small index >= len")
        require(node.read(va+0x123, 8, ".text") == bytes.fromhex("493b942400010000"),
                "compare index with length")
        matched = [a for a in candidates if all(i in mask or x == y for i, (x, y)
                   in enumerate(zip(raw, node.code(a), strict=True)))]
        placed = [a for a in matched if base["place"](a, raw, fields) == node.code(a)]
        require(matched == [PERP, SPOT] and placed == [va], "twin disambiguation")
        for i in set(range(len(raw))) - mask:
            bad = bytearray(raw)
            bad[i] ^= 1
            require(base["place"](va, bad, fields) != node.code(va), "mutation")
        require(len(node.code(dest)) == size, "collector extent")
        gaps[tag] = dict(entry=collector(node, dest), frame=node.frame(dest), target_sha256=sha(node.code(dest)),
                         wrapper=stub.data().hex(), external=list(timing["relocations"](elf, stub.name))[0][:4])
        other = section(control, tag, 753)
        controls[tag] = dict(raw=other.data().hex(), size=len(other.data()))
        row.update(start=va, end=va+749, incoming=[dict(va=i.address, raw=i.bytes.hex()) for i in calls],
                   relocations=fields, source_body_sha256=row.pop("raw_sha256"), source_offset=0,
                   masked=matched, placed_matches=placed, mutated_positions=len(raw)-len(mask))
        records.append(row)
        print(tag, "masked", len(matched), "/", len(candidates), "placed", len(placed),
              "control", len(other.data()), "wrapper", len(stub.data()), "vs", size)
    require(records[0]["raw"] == records[1]["raw"], "shared unplaced template")
    paths = [HERE / "rows.rs", HERE / "build.sh", Path(base["__file__"]), Path(q["__file__"]),
             Path(timing["__file__"])]
    doc = dict(target_sha256=q["SHA"], records=records, candidates=candidates, controls=controls,
               uncredited_search=helper, collectors=gaps, memcmp_slot=hex(CMP[2]),
               sources={str(p.relative_to(ROOT)): sha(p.read_bytes()) for p in paths})
    return (json.dumps(doc, indent=2) + "\n").encode(), bytes.fromhex(records[0]["raw"])


def build_delta(records, bodies_sha, census_sha):
    path = HERE.relative_to(ROOT).as_posix()
    evidence, source = path + "/census.json", path + "/bodies.bin"
    windows = []
    for i, (va, row) in enumerate(zip(ROOTS, records, strict=True)):
        require(row["start"] == va and row["placed_matches"] == [va], "registration")
        windows.append(dict(id=WINDOW_PREFIX + format(va, "x"), component="info-api",
                            label="openOrders user lookup and cursor setup for " + ROOTS[va][0] + " market",
                            target="node115", start=va, end=row["end"], evidence=evidence,
                            target_body_sha256=row["target_sha256"],
                            source_kind="Independent Rust market projection",
                            boundary_basis="Full #115 FDE, rustc 1.95.0 STT_FUNC, caller and collector edges",
                            source=dict(path=source, encoding="binary", offset=0,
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
