"""RE-004 #3908. Bind the full spot amount conversion FDE and LazyLock data."""
import argparse
import io
import json
from pathlib import Path
import re
import runpy
import struct

import capstone as cs
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
prior = runpy.run_path(str(ROOT / "research/work-items/RE-004-node115-perp-twap-trigger/census.py"))
check, sha, ref = (prior[k] for k in ("check", "sha", "ref"))
DIGEST = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
WINDOW_PREFIX = "node115-re004-spot-amount-linked-"
VA, END = 0x22e5090, 0x22e537d
LAZY, TABLE = 0x64fd958, 0x6476b20
DEST = [0x29aea00, 0x4716cc0, LAZY, LAZY, 0x46de680, 0x292a0c0,
        0x451210, 0x450170, 0x459718, 0x459010, LAZY, LAZY,
        TABLE, 0x6476b48, 0x64df9f0, 0x6476678, 0x64df620]
DIRECT = {0x29aea00: "7divisor17h", 0x4716cc0: "3get17h",
          0x46de680: "6lookup17h", 0x292a0c0: "6margin17h"}
CONSTANT = {0x451210: 16, 0x450170: 16, 0x459718: 8, 0x459010: 8}
GOT = {0x64df9f0: ("Once4call", 0x5c87d50),
       0x64df620: ("panic_bounds_check", 0x1680cbf)}
LOC = {0x6476b48: ("library/std/src/sync/once.rs", 219, 20),
       0x6476678: ("l1/src/spot_meta.rs", 590, 25)}


def build_delta(records, bodies_sha, census_sha):
    r, = records
    check(r["relocation_qualified"] and (r["start"], r["end"]) == (VA, END), "qualification")
    code, evidence = [str(HERE.relative_to(ROOT) / f) for f in ("bodies.bin", "census.json")]
    window = dict(id=WINDOW_PREFIX + format(VA, "x"), component="assets", target="node115",
                  label="Spot size, bounds and duration conversion (0x22e5090)",
                  start=VA, end=END, target_body_sha256=r["target_body_sha256"],
                  source=dict(path=code, offset=0, length=r["bytes"], encoding="binary",
                              body_sha256=r["source_body_sha256"]),
                  source_kind="first-party clean-room rebuild",
                  boundary_basis="Complete #115 FDE and rustc STT_FUNC with corresponding CFI",
                  evidence=evidence,
                  relocations=dict(path=evidence, pointer=["records", 0, "relocations"]))
    return dict(windows=[window], evidence_sha256={code: bodies_sha, evidence: census_sha})


def callers(im):

    start, data = im.text_bytes()
    rows = []
    for hit in re.finditer(b"\xe8", data):
        off = hit.start()
        site = start + off
        if site+5+struct.unpack_from("<i", data, off+1)[0] != VA:
            continue
        lo, hi = im.fde(site)
        block = prior["decode"](ref.blob_at(im, lo, hi-lo), lo)
        call, = [i for i in block if i.address == site and i.mnemonic == "call"]
        rows.append(dict(site=site, start=lo, end=hi, raw=call.bytes.hex()))
    check([r["site"] for r in rows] == [0x2d36a84], "direct caller")
    return rows


def frame_check(im, obj, frame):
    syms = obj.get_section_by_name(".symtab")
    rel, = [r for r in obj.get_section_by_name(".rela.eh_frame").iter_relocations()
            if obj.get_section(syms.get_symbol(r["r_info_sym"])["st_shndx"]).name == ".text.check"]
    check((rel["r_info_type"], rel["r_addend"]) == (2, 0), "frame PC32")
    eh = obj.get_section_by_name(".eh_frame").data()
    start = rel["r_offset"] - 8
    cie = start+4-struct.unpack_from("<I", eh, start+4)[0]
    size = 4+struct.unpack_from("<I", eh, start)[0]
    src, dst = eh[start:start+size], ref.blob_at(im, frame["fde"], 80)
    common = eh[cie:cie+24]
    check(common == ref.blob_at(im, frame["cie"], 24) and common[9:12] == b"zR\0", "CIE")
    check(frame["lsda"] is None and size in (80, 84) and not any(src[80:])
          and src[12:80] == dst[12:] and struct.unpack_from("<I", src, 12)[0] == END-VA, "CFI")
    return dict(cie=common.hex(), source_fde=src.hex(), target_fde=dst.hex())


def label(obj, sym):
    return sym.name or obj.get_section(sym["st_shndx"]).name


def binding(im, obj, dest, field, addend):
    kind, add, sym = field
    name = label(obj, sym)
    check(add == addend, "addend")
    if dest in DIRECT:
        check(kind == 4 and DIRECT[dest] in name, "direct role")
        return dict(fde=im.exact_fde(dest))
    if dest in GOT:
        role, addr = GOT[dest]
        check(kind == 9 and role in name and im.relative()[dest] == addr, "GOT")
        return dict(fde=im.exact_fde(addr))
    check(kind == 2, "PC32")
    data = prior["contents"](obj, sym, [obj])
    if dest in CONSTANT:
        width = CONSTANT[dest]
        check(data[:width] == ref.blob_at(im, dest, width), "constant")
        return dict(data=data[:width].hex())
    if dest in LOC:
        loc = im.location(dest, im.relative())
        src = struct.unpack_from("<QII", data, 8)
        check(loc == LOC[dest] and all(src), "Location")
        if dest == 0x6476b48:
            check(src[1:] == loc[1:], "Once Location")
        return dict(location=loc, probe_location=src)
    if dest == LAZY:
        check("DEFAULT_STATE" in name and len(data) == 88 and data[80] == 3, "LazyLock")
        expected = [(0, "default", 0x3d25c00)]
    else:
        check(dest == TABLE and len(data) == 40 and struct.unpack_from("<QQQ", data) == (0, 8, 8),
              "Once table")
        expected = [(24, "vtable", 0x3ced300), (32, "call_once_force", 0x3c4c590)]
    check(data == ref.blob_at(im, dest, len(data)), "unplaced data")
    refs = obj.get_section_by_name(".rela" + obj.get_section(sym["st_shndx"]).name)
    table = obj.get_section(refs["sh_link"])
    pointers = []
    for r, (off, role, fn) in zip(refs.iter_relocations(), expected, strict=True):
        source = label(obj, table.get_symbol(r["r_info_sym"]))
        check((r["r_offset"], r["r_info_type"], r["r_addend"]) == (off, 1, 0)
              and role in source and im.relative()[dest+off] == fn, "data pointer")
        pointers.append(dict(offset=off, source=source, target=fn))
    return dict(unplaced=data.hex(), pointers=pointers)


def symbol(folder):
    objs = [ELFFile(io.BytesIO(p.read_bytes())) for p in folder.glob("probe.probe*.rcgu.o")]
    obj, = [o for o in objs if o.get_section_by_name(".text.check")]
    sym, = obj.get_section_by_name(".symtab").get_symbol_by_name("check")
    sec = obj.get_section(sym["st_shndx"])
    check(sec.name == ".text.check" and sym["st_info"]["type"] == "STT_FUNC"
          and sym["st_value"] == 0 and sym["st_size"] == len(sec.data()), "symbol")
    return obj, sec.data(), prior["references"](obj, "check")


def place(body, masks, destinations):
    result = bytearray(body)
    for field, target in zip(masks, destinations, strict=True):
        offset = field["offset"]
        check(body[offset:offset+4] == bytes(4), "unexpected object displacement")
        struct.pack_into("<i", result, offset, target + field["addend"] - (VA + offset))
    return bytes(result)


def inspect(im, frame, folder):
    obj, body, refs = symbol(folder)
    check(len(body) == END-VA, "extent")
    target = ref.blob_at(im, VA, END-VA)
    instructions = prior["decode"](body, 0)
    starts = {i.address for i in instructions}
    check(starts == {i.address-VA for i in prior["decode"](target, VA)}, "instruction boundaries")
    edges, masks = [], []
    for i in instructions:
        if i.group(cs.CS_GRP_JUMP):
            check(i.operands[0].type == cs.x86.X86_OP_IMM and i.operands[0].imm in starts, "branch")
        if i.mnemonic == "call" and i.operands[0].type == cs.x86.X86_OP_IMM:
            off = i.address+i.imm_offset
        elif any(op.type == cs.x86.X86_OP_MEM and op.mem.base == cs.x86.X86_REG_RIP for op in i.operands):
            off = i.address+i.disp_offset
        else:
            check(i.mnemonic != "call", "unresolved call")
            continue
        check(off+4 == i.address+i.size, "operand")
        field = refs.pop(off)
        kind, add, sym = field
        dest = DEST[len(edges)]
        evidence = binding(im, obj, dest, field, 76 if off in (0x92, 0x2a6) else -4)
        edges.append(dict(site=VA+i.address, symbol=label(obj, sym), address=dest, binding=evidence))
        masks.append(dict(offset=off, width=4, kind=kind, addend=add))
    check(not refs and len(edges) == len(DEST), "references")
    stats = prior["compare"](body, target, masks)
    placed = place(body, masks, DEST)
    check(placed == target and stats["relocation_qualified"], "placement")
    for j in range(len(DEST)):
        wrong = DEST.copy()
        wrong[j] += 1
        check(place(body, masks, wrong) != target, "wrong placement")
    for off in range(len(body)):
        damaged = bytearray(body)
        damaged[off] ^= 1
        try:
            other = place(damaged, masks, DEST)
        except ValueError as exc:
            check(str(exc) == "unexpected object displacement", "negative control")
        else:
            check(other != target, "missed mutation")
    return body, dict(**frame, **stats, source_offset=0, edges=edges, relocations=masks,
                      instructions=len(starts), unwind=frame_check(im, obj, frame),
                      target_body_sha256=sha(target), source_body_sha256=sha(body),
                      placed_sha256=sha(placed))


def linked_helpers(im, folder):
    # Trace the actual probe calls and data pointers before comparing each helper.
    elf = ELFFile(io.BytesIO((folder/"libprobe.so").read_bytes()))
    syms = {s["st_value"]: s for s in elf.get_section_by_name(".symtab").iter_symbols()
            if s["st_info"]["type"] == "STT_FUNC" and s["st_size"]}
    dyn = {r["r_offset"]: r["r_addend"] for r in elf.get_section_by_name(".rela.dyn").iter_relocations()
           if r["r_info_type"] == 8}
    text = elf.get_section_by_name(".text")
    entry, = [addr for addr, sym in syms.items() if sym.name == "check"]

    def edge(addr, offset):
        i = addr + offset - text["sh_addr"]
        return addr+offset+4+struct.unpack_from("<i", text.data(), i)[0]

    lazy, table = edge(entry, 0xb6), edge(entry, 0x2ad)
    check(lazy == edge(entry, 0x28a) == edge(entry, 0x92)-80 == edge(entry, 0x2a6)-80,
          "linked default")
    for offset, va in [(0x63, 0x29aea00), (0x8c, 0x4716cc0), (0xdf, 0x46de680), (0x18a, 0x292a0c0)]:
        check(DIRECT[va] in syms[edge(entry, offset)].name, "linked call")
    bridge = edge(entry, 0xdf)
    array = edge(bridge, 1)
    check(syms[bridge]["st_size"] == 5 and "7try_map" in syms[array].name, "array adapter")
    deque = edge(array, 0xaa)
    check(deque == edge(array, 0x17e), "two balance reads")
    helper = {0x4716cc0: (edge(entry, 0x8c), "3get17h", [0x4717440, 0x3ee69c0, 0x6493b30, 0x64df620]),
              0x45584b0: (deque, "binary_search_by", []),
              0x3d25c00: (dyn[lazy], "default", []),
              0x3ced300: (dyn[table+24], "vtable", [0x6476b60, 0x64df830, 0x64dffd0]),
              0x3c4c590: (dyn[table+32], "call_once_force", [0x6476b60, 0x64df830, 0x64dffd0])}
    check(im.relative()[0x64dffd0] == 0x5c9d1a0 and im.relative()[0x64df830] == 0x1680c10,
          "panic hooks")
    check(im.location(0x6476b60, im.relative()) == ("library/std/src/sync/once.rs", 219, 49),
          "Once diagnostic")
    path, line, col = im.location(0x6493b30, im.relative())
    check(path.endswith("indexmap/src/map.rs") and (line, col) == (762, 26), "index diagnostic")
    objs = [ELFFile(io.BytesIO(p.read_bytes())) for p in folder.glob("probe.probe*.rcgu.o")]
    rows = []
    for va, (addr, role, dests) in helper.items():
        name = syms[addr].name
        check(role in name, "linked helper")
        obj, = [o for o in objs if o.get_section_by_name(".text."+name)]
        raw = obj.get_section_by_name(".text."+name).data()
        start, end = im.exact_fde(va)
        check(len(raw) == end-start == syms[addr]["st_size"], "helper extent")
        target = ref.blob_at(im, va, len(raw))
        fields = prior["references"](obj, name) if dests else {}
        masks, code = [], bytearray(raw)
        for (off, (kind, add, sym)), dest in zip(fields.items(), dests, strict=True):
            check(add == -4 and raw[off:off+4] == bytes(4), "helper relocation")
            if dest in (0x4717440, 0x3ee69c0):
                check(kind == 4 and syms[edge(addr, off)].name == sym.name, "hash or find")
            else:
                check(kind == (2 if dest in (0x6493b30, 0x6476b60) else 9), "helper reference")
            masks.append(dict(offset=off, kind=kind, addend=add, width=4,
                              symbol=label(obj, sym), destination=dest))
            struct.pack_into("<i", code, off, dest+add-va-off)
        check(code == target, "helper placement")
        rows.append(dict(start=va, end=end, name=name, linked=addr, raw=raw.hex(), fields=masks,
                         target_sha256=sha(target), **prior["compare"](raw, target, masks)))
    # Keep the failed comparison. No fields are masked on this unequal extent.
    src = text.data()[array-text["sh_addr"]:array-text["sh_addr"]+syms[array]["st_size"]]
    start, end = im.exact_fde(0x46de680)
    dst = ref.blob_at(im, start, end-start)
    check((len(src), len(dst)) == (472, 496), "array mismatch control")
    return rows, dict(source=src.hex(), target=dst.hex(), start=start, end=end,
                      equal_at_same_offset_before_shorter_end=sum(x == y for x, y in zip(src, dst)))


def main(out, generate):
    im = ref.x.load_image(expected=DIGEST)
    check(im.exact_fde(VA) == (VA, END), "node extent")
    frame, = [r for r in prior["eh_frame_records"](im.blob, im.sections)[1] if r["start"] == VA]
    body, rec = inspect(im, frame, out/"a")
    check((body, rec) == inspect(im, frame, out/"b"), "build drift")
    rec["callers"] = callers(im)
    helpers, mismatch = linked_helpers(im, out/"a")
    check((helpers, mismatch) == linked_helpers(im, out/"b"), "helper drift")
    _, bad, fields = symbol(out/"changed")
    check(len(bad) != len(body) or not prior["compare"](bad, body, rec["relocations"])["relocation_qualified"],
          "wrong side accepted")
    doc = dict(target=DIGEST, records=[rec], uncredited_helpers=helpers, array_gap=mismatch, wrong_side=dict(length=len(bad), raw=bad.hex()))
    for name, data in [("bodies.bin", body), ("census.json", (json.dumps(doc, indent=2, sort_keys=True)+"\n").encode())]:
        if generate:
            (HERE/name).write_bytes(data)
        check((HERE/name).read_bytes() == data, "stale " + name)
        print(name, sha(data))
    print("RE-004 node #115", DIGEST, "0x22e5090..0x22e537d two builds agree")
    for key in ("bytes", "raw_equal_bytes", "relocation_bytes", "non_relocation_difference_offsets",
                "instructions", "callers"):
        print(key, rec[key])
    for row in helpers:
        print("linked", hex(row["start"]), row["raw_equal_bytes"], "/", row["bytes"], "raw equal")
    print("Unmatched array mapping 0x46de680", len(mismatch["source"])//2, "vs", len(mismatch["target"])//2)
    print("Rejected", len(body), "bit flips and", len(DEST), "shifted destinations")
    print("CIE and CFI agree, no LSDA. unchanged side rejected, length", len(bad))


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("out", type=Path)
    parser.add_argument("--generate", action="store_true")
    args = parser.parse_args()
    main(args.out, args.generate)
