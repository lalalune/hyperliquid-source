"""RE-004 #3908. Complete spot minimum FDE and relocation payloads."""
import argparse
import io
import json
from pathlib import Path
import runpy
import struct

import capstone as cs
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
prior = runpy.run_path(str(HERE.with_name("RE-004-node115-perp-twap-trigger") / "census.py"))
check, sha, ref = (prior[k] for k in ("check", "sha", "ref"))
DIGEST = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
WINDOW_PREFIX = "node115-re004-spot-minimum-"
VA, END = 0x22f0470, 0x22f06b8
DEST = [0x64e4f78, 0x64e4f80, 0x64df498, 0x64df480, 0x64df508, 0x453b70,
        0x4557b0, 0x450f10, 0x458cd0, 0x64768d8, 0x64df830, 0x6476678, 0x64df620, 0x64df498]
HOOKS = {0x64e4f78: ("closing", 0x3c0f570), 0x64e4f80: ("minimum", 0x3d1a070)}
LOC = {0x64768d8: (119, 33), 0x6476678: (590, 25)}
DATA = {0x453b70: bytes([255])*4 + bytes(12), 0x4557b0: bytes([238])*4 + bytes(12),
        0x450f10: bytes([238])*16, 0x458cd0: struct.pack("<d", 1e8)}


def build_delta(records, bodies_sha, census_sha):
    r, = records
    check(r["relocation_qualified"] and (r["start"], r["end"]) == (VA, END), "qualification")
    code, evidence = [str(HERE.relative_to(ROOT) / f) for f in ("bodies.bin", "census.json")]
    window = dict(id=WINDOW_PREFIX + format(VA, "x"), component="assets", target="node115",
                  label="Spot minimum notional and quote name (0x22f0470)", start=VA, end=END,
                  target_body_sha256=r["target_body_sha256"],
                  source=dict(path=code, offset=0, length=r["bytes"], encoding="binary",
                              body_sha256=r["source_body_sha256"]),
                  source_kind="first-party clean-room rebuild",
                  boundary_basis="Complete #115 FDE and rustc STT_FUNC with corresponding CFI",
                  evidence=evidence,
                  relocations=dict(path=evidence, pointer=["records", 0, "relocations"]))
    return dict(windows=[window], evidence_sha256={code: bodies_sha, evidence: census_sha})


def frame_check(im, obj, frame):
    syms = obj.get_section_by_name(".symtab")
    rel, = [r for r in obj.get_section_by_name(".rela.eh_frame").iter_relocations()
            if obj.get_section(syms.get_symbol(r["r_info_sym"])["st_shndx"]).name == ".text.check"]
    check((rel["r_info_type"], rel["r_addend"]) == (2, 0), "frame PC32")
    eh = obj.get_section_by_name(".eh_frame").data()
    start = rel["r_offset"] - 8
    cie = start+4-struct.unpack_from("<I", eh, start+4)[0]
    src, dst = eh[start:start+80], ref.blob_at(im, frame["fde"], 80)
    common = eh[cie:cie+24]
    check(common == ref.blob_at(im, frame["cie"], 24) and common[9:12] == b"zR\0", "CIE")
    check(frame["lsda"] is None and src[:4] == dst[:4] == struct.pack("<I", 76)
          and src[12:] == dst[12:] and struct.unpack_from("<I", src, 12)[0] == END-VA, "CFI")
    return dict(cie=common.hex(), source_fde=src.hex(), target_fde=dst.hex())


def binding(im, obj, dest, relocation):
    kind, addend, sym = relocation
    check(addend == -4, "addend")
    if dest in HOOKS:
        role, addr = HOOKS[dest]
        check(kind == 9 and sym.name == role and im.relative()[dest] == addr, "hook")
        return dict(role=role, target_fde=im.exact_fde(addr))
    if dest in LOC or dest in DATA:
        check(kind == 2, "PC32")
        payload = prior["contents"](obj, sym, [obj])
        if dest in LOC:
            loc = im.location(dest, im.relative())
            check(loc == ("l1/src/spot_meta.rs", *LOC[dest]), "Location")
            length, line, col = struct.unpack_from("<QII", payload, 8)
            check(length and line and col, "source Location")
            return dict(location=loc, probe_location=[length, line, col])
        expected = DATA[dest]
        check(ref.blob_at(im, dest, len(expected)) == expected, "target constant")
        check(payload[:len(expected)] == expected, "compiled constant " + hex(dest))
        return dict(constant=expected.hex())
    if dest == 0x64df620:
        check(kind == 9 and "panic_bounds_check" in sym.name and im.relative()[dest] == 0x1680cbf,
              "bounds")
        return dict(resolved="0x1680cbf")
    return prior["bind"](im, obj, [obj], dest, relocation)


def symbol(folder):
    objs = [ELFFile(io.BytesIO(p.read_bytes())) for p in folder.glob("probe.probe*.rcgu.o")]
    obj, = [o for o in objs if o.get_section_by_name(".text.check")]
    sym, = obj.get_section_by_name(".symtab").get_symbol_by_name("check")
    sec = obj.get_section(sym["st_shndx"])
    check(sec.name == ".text.check" and sym["st_info"]["type"] == "STT_FUNC"
          and sym["st_value"] == 0 and sym["st_size"] == len(sec.data()) == END-VA, "extent")
    return obj, sec.data(), prior["references"](obj, "check")


def place(body, masks, addresses):
    result = bytearray(body)
    for field, addr in zip(masks, addresses, strict=True):
        off = field["offset"]
        check(body[off:off+4] == bytes(4), "unexpected object displacement")
        struct.pack_into("<i", result, off, addr+field["addend"]-VA-off)
    return bytes(result)


def inspect(im, frame, folder):
    obj, body, refs = symbol(folder)
    target = ref.blob_at(im, VA, END-VA)
    instructions = prior["decode"](body, 0)
    starts = {i.address for i in instructions}
    check(starts == {i.address-VA for i in prior["decode"](target, VA)}, "instruction boundaries")
    edges, masks, branches = [], [], []
    for i in instructions:
        if i.group(cs.CS_GRP_JUMP):
            check(i.operands[0].type == cs.x86.X86_OP_IMM and i.operands[0].imm in starts, "branch")
            branches.append([i.address, i.mnemonic, i.operands[0].imm])
        if not any(op.type == cs.x86.X86_OP_MEM and op.mem.base == cs.x86.X86_REG_RIP
                   for op in i.operands):
            check(i.mnemonic != "call", "unexpected call")
            continue
        off = i.address + i.disp_offset
        check(i.modrm & 0xc7 == 5 and off+4 == i.address+i.size and body[off:off+4] == bytes(4),
              "RIP displacement")
        relocation = refs.pop(off)
        kind, add, sym = relocation
        dest = DEST[len(edges)]
        check(VA+off+4+struct.unpack_from("<i", target, off)[0] == dest, "wrong destination")
        edges.append(dict(site=VA+i.address, symbol=sym.name or obj.get_section(sym["st_shndx"]).name,
                          address=dest, binding=binding(im, obj, dest, relocation)))
        masks.append(dict(offset=off, width=4, kind=kind, addend=add))
    placed = place(body, masks, DEST)
    check(not refs and len(edges) == len(DEST), "references")
    stats = prior["compare"](body, target, masks)
    check(placed == target and stats["relocation_qualified"], "placement")
    for off in range(len(body)):
        changed = bytearray(body)
        changed[off] ^= 1
        try:
            altered = place(changed, masks, DEST)
        except ValueError as exc:
            check(str(exc) == "unexpected object displacement", "negative control")
        else:
            check(altered != target, "missed source edit")
    for j in range(len(DEST)):
        wrong = DEST.copy()
        wrong[j] += 1
        check(place(body, masks, wrong) != target, "wrong placement")
    return body, dict(**frame, **stats, source_offset=0, edges=edges, branches=branches, relocations=masks,
                      instructions=len(starts), unwind=frame_check(im, obj, frame),
                      target_body_sha256=sha(target), source_body_sha256=sha(body),
                      placed_sha256=sha(placed))


def main(out, generate):
    im = ref.x.load_image(expected=DIGEST)
    check(im.exact_fde(VA) == (VA, END), "node extent")
    frame, = [r for r in prior["eh_frame_records"](im.blob, im.sections)[1] if r["start"] == VA]
    body, rec = inspect(im, frame, out/"a")
    check((body, rec) == inspect(im, frame, out/"b"), "build drift")
    rec["callers"] = prior["callers"](im, VA, [0x23f1369, 0x28955a0])
    obj, bad, fields = symbol(out/"changed")
    check(bad == body, "changed text")
    rejected = []
    for field, dest in zip(rec["relocations"], DEST, strict=True):
        try:
            binding(im, obj, dest, fields[field["offset"]])
        except ValueError as error:
            check(str(error) == "compiled constant " + hex(dest), "unexpected rejection")
            rejected.append(hex(dest))
    check(rejected == ["0x4557b0", "0x450f10"], "negative control")
    doc = dict(target=DIGEST, records=[rec], changed_exemption_rejected=rejected)
    for name, data in [("bodies.bin", body), ("census.json", (json.dumps(doc, indent=2, sort_keys=True)+"\n").encode())]:
        if generate:
            (HERE/name).write_bytes(data)
        check((HERE/name).read_bytes() == data, "stale " + name)
        print(name, sha(data))
    print("RE-004 node #115", DIGEST, "0x22f0470..0x22f06b8 two builds agree")
    for key in ("bytes", "raw_equal_bytes", "relocation_bytes", "non_relocation_difference_offsets",
                "instructions", "callers"):
        print(key, rec[key])
    print("Rejected", len(body), "source bit flips and", len(DEST), "shifted destinations")
    print("CIE and CFI agree, no LSDA. Same text, changed exemption rejected", rejected)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("out", type=Path)
    parser.add_argument("--generate", action="store_true")
    args = parser.parse_args()
    main(args.out, args.generate)
