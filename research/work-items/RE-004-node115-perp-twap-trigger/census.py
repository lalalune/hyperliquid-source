"""RE-004 #3908, perpetual trigger view comparison. No captured code is run."""
import argparse
import hashlib
import io
import json
from pathlib import Path
import struct
import sys

import capstone as cs
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "research/work-items/RE-004-node115-spot-twap-view-units"))
import verify as ref
from byte_progress import compare
from fde_extents import eh_frame_records, uleb

DIGEST = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"

WINDOW_PREFIX = "node115-re004-perp-trigger-"
VA, END = 0x2a81140, 0x2a81545
CALLS = [0x229e0c4, 0x2c2f3b2, 0x2d32fc1, 0x2d3605e]
LOC = {0x64768a8: ("l1/src/perp_meta.rs", 163, 38),
       0x6478258: ("l1/src/perp_meta.rs", 287, 28)}
GOT = {0x64e1890: "round", 0x64df480: "_rjem_malloc", 0x64df830: "unwrap_failed",
       0x64df848: "panic_const_sub_overflow", 0x64df498: "handle_error",
       0x64df4a0: "_rjem_sdallocx"}
SIZES = {**{k: 8 for k in ref.CONSTANTS}, 0x451210: 16, 0x450170: 16, 0x4599a0: 8,
         ref.SIZE_TABLE: 2048, ref.PRICE_TABLE: 2048}
DEST = [0x64df480, 0x64df508, 0x451210, 0x450170, 0x60d448, 0x64768a8, 0x64df830,
        0x459a60, 0x64e1890, 0x459090, 0x459090, 0x5ed748, 0x451210, 0x450170,
        0x459360, 0x458d58, 0x64768a8, 0x64df830, 0x6478258, 0x64df848,
        0x64df498, 0x64df4a0, 0x63f0a50]


def check(ok, reason):
    if not ok:
        raise ValueError(reason)


def sha(b):
    return hashlib.sha256(b).hexdigest()


def decode(data, base):
    decoder = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
    decoder.detail = True
    ins = list(decoder.disasm(data, base))
    check(sum(i.size for i in ins) == len(data), "extent")
    return ins


def contents(obj, symbol, objects):
    if symbol["st_shndx"] == "SHN_UNDEF":
        (obj, symbol), = [(o, s) for o in objects for s in o.get_section_by_name(".symtab").iter_symbols()
                          if s.name == symbol.name and isinstance(s["st_shndx"], int)]
    sec = obj.get_section(symbol["st_shndx"])
    return sec.data()[symbol["st_value"]:]


def references(obj, name):
    table = obj.get_section_by_name(".rela.text." + name)
    syms = obj.get_section(table["sh_link"])
    return {r["r_offset"]: (r["r_info_type"], r["r_addend"], syms.get_symbol(r["r_info_sym"]))
            for r in table.iter_relocations()}


def bind(image, obj, objects, dest, relocation):
    kind, addend, sym = relocation
    label = sym.name or obj.get_section(sym["st_shndx"]).name
    check(addend == -4, "addend")
    result = dict(symbol=label, kind=kind, addend=addend, destination=hex(dest))
    if dest in GOT:
        check(kind == 9 and GOT[dest] in label, "GOT role")
        expected = ref.SLOTS.get(dest, 0x635de30)
        check(image.relative()[dest] == expected, "GOT value")
        result["resolved"] = hex(expected)
    elif dest == 0x64df508:
        check(label == "memcpy" and kind == 9, "copy role")
        _, tag, add, index = next(r for r in image.relocations() if r[0] == dest)
        node = ELFFile(io.BytesIO(image.blob))
        check(tag == 6 and not add and node.get_section_by_name(".dynsym").get_symbol(index).name
              == "memcpy", "GLOB_DAT")
        result["dynamic_symbol"] = index
    elif dest == 0x63f0a50:
        check(kind == 4 and label == "_Unwind_Resume", "resume")
        plt = ref.blob_at(image, dest, 6)
        check(plt[:2] == b"\xff\x25" and dest + 6 + struct.unpack("<i", plt[2:])[0] == 0x64ee178, "PLT")
    else:
        check(kind == 2, "data role")
        data = contents(obj, sym, objects)
        if dest in LOC:
            check(image.location(dest, image.relative()) == LOC[dest], "target Location")
            size, line, col = struct.unpack_from("<QII", data, 8)
            check(size and line and col, "location")
            result.update(source_location=[size, line, col], target_location=LOC[dest])
        else:
            size = SIZES[dest]
            start = addend + 4
            original = ref.blob_at(image, dest, size)
            check(data[start:start+size] == original, "data " + hex(dest))
            result.update(bytes=size, sha256=sha(original))
    return result


def pads(data, ins):
    check(data[:4] == bytes.fromhex("ffff011c") and len(data) == 32, "LSDA encoding")
    boundaries = {row.address-ins[0].address: i for i, row in enumerate(ins)}
    offsets = list(boundaries)
    boundaries[offsets[-1]+ins[-1].size] = len(ins)
    rows = []
    at = 4
    while at < 32:
        lo, at = uleb(data, at, 32)
        length, at = uleb(data, at, 32)
        pad, at = uleb(data, at, 32)
        action, at = uleb(data, at, 32)
        check(action == 0, "cleanup only")
        rows.append([boundaries[lo], boundaries[lo + length], boundaries[pad] if pad else None])
    return rows


def unwind(image, obj, f, name, a, b):
    syms = obj.get_section_by_name(".symtab")
    eh = obj.get_section_by_name(".eh_frame").data()
    refs = {}
    for rel in obj.get_section_by_name(".rela.eh_frame").iter_relocations():
        symbol = syms.get_symbol(rel["r_info_sym"])
        check(rel["r_info_type"] == 2 and not rel["r_addend"], "frame PC32")
        refs[rel["r_offset"]] = symbol.name or obj.get_section(symbol["st_shndx"]).name
    start, = [pos-8 for pos, label in refs.items() if label == ".text." + name]
    cie = start+4-struct.unpack_from("<I", eh, start+4)[0]
    check(refs[cie+19] == "DW.ref.rust_eh_personality", "personality reference")
    src_cie = eh[cie:cie+32]
    dst_cie = ref.blob_at(image, f["cie"], 32)
    check(src_cie[:19]+src_cie[23:] == dst_cie[:19]+dst_cie[23:], "CIE")
    src = eh[start:start+4+struct.unpack_from("<I", eh, start)[0]]
    check(len(src) in (84, 88) and not any(src[84:]), "object CFI padding")
    dst = ref.blob_at(image, f["fde"], 84)
    for frame, ins in [(src, b), (dst, a)]:
        check(struct.unpack_from("<I", frame)[0] == len(frame)-4 and frame[16] == 4
              and struct.unpack_from("<I", frame, 12)[0] == sum(row.size for row in ins), "FDE length")
        delta, = struct.unpack_from("<H", frame, 56)
        epilogue = next(row for row in ins if row.mnemonic == "pop")
        check(frame[55] == 3 and epilogue.address-ins[0].address == 14+delta, "CFI advance")
    check(src[21:56]+src[58:84] == dst[21:56]+dst[58:], "CFI program")
    if name == "trigger":
        check(src[12:17]+src[56:58] == dst[12:17]+dst[56:58], "trigger CFI")
    section = refs[start+17]
    check(section == ".gcc_except_table." + name, "LSDA relocation")
    lsda = obj.get_section_by_name(section).data()
    table = ref.blob_at(image, f["lsda"], 32)
    rows = pads(table, a)
    source_rows = pads(lsda, b)
    if name == "trigger":
        check(table == lsda and rows == source_rows, "trigger LSDA")
    else:
        check([[v - 2 if v and v >= 240 else v for v in row] for row in rows] == source_rows,
              "running LSDA")
    check(sum(r[2] is not None for r in rows) == 2, "landing pads")
    return dict(target_fde=dst.hex(), source_fde=src.hex(), target_cie=dst_cie.hex(),
                source_cie=src_cie.hex(), target_lsda=table.hex(), source_lsda=lsda.hex(),
                ranges_by_instruction=rows, addresses=f)


def build_delta(records, bodies_sha, census_sha):
    base = HERE.relative_to(ROOT)
    code, evidence = [str(base / f) for f in ("bodies.bin", "census.json")]
    windows = []
    for i, r in enumerate(records):
        check(r["relocation_qualified"], "unqualified")
        windows.append(dict(id=WINDOW_PREFIX + format(r["start"], "x"),
                            label=f"{r['name']} perpetual TWAP trigger view, size and price scaling ({r['start']:#x})",
                            component="assets", target="node115", start=r["start"], end=r["end"],
                            target_body_sha256=r["target_body_sha256"],
                            source=dict(path=code, offset=r["source_offset"], length=r["bytes"],
                                        encoding="binary", body_sha256=r["source_body_sha256"]),
                            source_kind="first-party clean-room rebuild",
                            boundary_basis="Complete #115 FDE and rustc STT_FUNC with corresponding CFI",
                            evidence=evidence,
                            relocations=dict(path=evidence, pointer=["records", i, "relocations"])))
    return dict(windows=windows, evidence_sha256={code: bodies_sha, evidence: census_sha})


def callers(image, va=VA, calls=CALLS):
    base, text = image.text_bytes()
    hits = []
    at = text.find(b"\xe8")
    while 0 <= at <= len(text)-5:
        site = base + at
        if site + 5 + struct.unpack_from("<i", text, at+1)[0] == va:
            start, end = image.fde(site)
            block = decode(ref.blob_at(image, start, end-start), start)
            check(any(i.address == site and i.mnemonic == "call" and i.operands[0].imm == va
                      for i in block), "caller instruction")
            hits.append(dict(site=site, start=start, end=end, raw=text[at:at+5].hex()))
        at = text.find(b"\xe8", at+1)
    check([h["site"] for h in hits] == calls, "direct callers")
    return hits


def check_placement(source, target, masks):
    placed = bytearray(source)
    for mask, dest in zip(masks, DEST, strict=True):
        offset = mask["offset"]
        struct.pack_into("<i", placed, offset, dest + mask["addend"] - VA - offset)
    check(placed == target, "placement")


def analyze(directory):
    image = ref.x.load_image(expected=DIGEST)
    check(image.exact_fde(VA) == (VA, END), "target FDE")
    frame, = [r for r in eh_frame_records(image.blob, image.sections)[1] if r["start"] == VA]
    objects = [ELFFile(io.BytesIO(p.read_bytes())) for p in
               sorted(directory.glob("view_probe*perp_view*rcgu.o.rcgu.o"))]
    obj, = [o for o in objects if o.get_section_by_name(".text.trigger")]
    section = obj.get_section_by_name(".text.trigger")
    body = section.data()
    symbol, = obj.get_section_by_name(".symtab").get_symbol_by_name("trigger")
    check(symbol["st_info"]["type"] == "STT_FUNC" and symbol["st_value"] == 0
          and obj.get_section(symbol["st_shndx"]).name == section.name
          and symbol["st_size"] == len(body) == END-VA, "object extent")
    target = ref.blob_at(image, VA, len(body))
    a, b = decode(target, VA), decode(body, 0)
    check([i.address-VA for i in a] == [i.address for i in b], "boundaries")
    masks, edges, branches = [], [], []
    refs = references(obj, "trigger")
    for i in b:
        if i.group(cs.CS_GRP_JUMP):
            check(i.operands[0].imm in {j.address for j in b}, "branch")
            branches.append([i.address, i.mnemonic, i.operands[0].imm])
        if i.mnemonic == "call" and i.operands[0].type == cs.x86.X86_OP_IMM:
            check(i.imm_size == 4, "direct call")
            off = i.address + i.imm_offset
        elif any(op.type == cs.x86.X86_OP_MEM and op.mem.base == cs.x86.X86_REG_RIP for op in i.operands):
            # Capstone reports size 2 on some 66-prefixed SSE forms. Verify the
            # ModRM RIP mode, field offset, instruction end and actual ELF relocation.
            check(i.modrm & 0xc7 == 5 and i.disp_offset + 4 == i.size, "RIP disp32")
            off = i.address + i.disp_offset
        else:
            continue
        check(off+4 == i.address+i.size and body[off:off+4] == bytes(4), "operand")
        kind, addend, sym = refs.pop(off)
        dest = VA+off+4+struct.unpack_from("<i", target, off)[0]
        check(dest == DEST[len(edges)], "destination")
        masks.append(dict(offset=off, width=4, kind=kind, addend=addend))
        edges.append(dict(site=VA+i.address, **bind(image, obj, objects, dest, (kind, addend, sym))))
    check(not refs, "unused relocation")
    metrics = compare(body, target, masks)
    check(metrics["relocation_qualified"], "non-relocation difference")
    check_placement(body, target, masks)
    for offset in range(len(body)):
        damaged = bytearray(target)
        damaged[offset] ^= 1
        try:
            check_placement(body, damaged, masks)
        except ValueError:
            continue
        raise AssertionError("accepted mutation at " + hex(offset))
    try:
        compare(body[:-1], target, masks)
    except ValueError:
        pass
    else:
        raise AssertionError("truncated symbol")
    record = dict(**frame, **metrics, name="trigger", source_offset=0,
                  target_body_sha256=sha(target), source_body_sha256=sha(body),
                  calls=callers(image), instructions=len(a), branches=branches,
                  relocations=masks, edges=edges, rejected_bit_flips=len(body),
                  unwind=unwind(image, obj, frame, "trigger", a, b))
    return image, body, record


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("objects", type=Path)
    parser.add_argument("--generate", action="store_true")
    args = parser.parse_args()
    image, body, record = analyze(args.objects)
    doc = dict(target=DIGEST, records=[record], captured_binary_executed=False)
    for file, data in [("bodies.bin", body), ("census.json", (json.dumps(doc, indent=2, sort_keys=True)+"\n").encode())]:
        if args.generate:
            (HERE/file).write_bytes(data)
        check((HERE/file).read_bytes() == data, file)
        print(file, sha(data))
    print("Node #115", DIGEST, "0x2a81140..0x2a81545")
    for k in ("bytes", "instructions", "raw_equal_bytes", "relocation_bytes", "non_relocation_difference_offsets",
              "rejected_bit_flips"):
        print(k, record[k])
