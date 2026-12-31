"""RE-004 #3908. Bind the perpetual amount conversion FDE and position edge."""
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
WINDOW_PREFIX = "node115-re004-perp-amount-linked-"
VA, END = 0x22e5380, 0x22e5694
DEST = [0x64e4e80, 0x292a7c0, 0x451210, 0x450170, 0x459718, 0x459010,
        0x64768a8, 0x64df830]
DIRECT = {0x292a7c0: "6margin17h"}
CONSTANT = {0x451210: 16, 0x450170: 16, 0x459718: 8, 0x459010: 8}
GOT = {0x64e4e80: ("position", 0x44895f0), 0x64df830: ("unwrap_failed", 0x1680c10)}
LOC = {0x64768a8: ("l1/src/perp_meta.rs", 163, 38)}


def build_delta(records, bodies_sha, census_sha):
    r, = records
    check(r["relocation_qualified"] and (r["start"], r["end"]) == (VA, END), "qualification")
    code, evidence = [str(HERE.relative_to(ROOT) / f) for f in ("bodies.bin", "census.json")]
    window = dict(id=WINDOW_PREFIX + format(VA, "x"), component="assets", target="node115",
                  label="Perpetual size, bounds and duration conversion (0x22e5380)",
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
    check([r["site"] for r in rows] == [0x2d35ca4], "direct caller")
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
        return dict(location=loc, probe_location=src)
    raise ValueError("unknown destination")


def symbol(folder):
    objs = [ELFFile(io.BytesIO(p.read_bytes())) for p in folder.glob("perp.perp*.rcgu.o")]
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
        evidence = binding(im, obj, dest, field, -4)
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


def main(out, generate):
    im = ref.x.load_image(expected=DIGEST)
    check(im.exact_fde(VA) == (VA, END), "node extent")
    frame, = [r for r in prior["eh_frame_records"](im.blob, im.sections)[1] if r["start"] == VA]
    body, rec = inspect(im, frame, out/"a")
    check((body, rec) == inspect(im, frame, out/"b"), "build drift")
    rec["callers"] = callers(im)
    _, bad, fields = symbol(out/"changed")
    check(len(bad) != len(body) or not prior["compare"](bad, body, rec["relocations"])["relocation_qualified"],
          "exclusive limit accepted")
    doc = dict(target=DIGEST, records=[rec], exclusive_limit=dict(length=len(bad), raw=bad.hex()))
    for name, data in [("bodies.bin", body), ("census.json", (json.dumps(doc, indent=2, sort_keys=True)+"\n").encode())]:
        if generate:
            (HERE/name).write_bytes(data)
        check((HERE/name).read_bytes() == data, "stale " + name)
        print(name, sha(data))
    print("RE-004 node #115", DIGEST, "0x22e5380..0x22e5694 two builds agree")
    for key in ("bytes", "raw_equal_bytes", "relocation_bytes", "non_relocation_difference_offsets",
                "instructions", "callers"):
        print(key, rec[key])
    print("Rejected", len(body), "bit flips and", len(DEST), "shifted destinations")
    print("CIE and CFI agree, no LSDA. exclusive limit rejected, length", len(bad))


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("out", type=Path)
    parser.add_argument("--generate", action="store_true")
    args = parser.parse_args()
    main(args.out, args.generate)
