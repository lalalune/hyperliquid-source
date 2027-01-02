"""RE-004 #3908. Compare the outer iterator, three-path poll and uncredited drop helper."""
import argparse
import importlib.util
import io
import json
from pathlib import Path
import struct

import capstone as cs
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
SIBLING = HERE.with_name("RE-004-node115-perp-twap-trigger")
spec = importlib.util.spec_from_file_location("perp_view", SIBLING / "census.py")
base = importlib.util.module_from_spec(spec)
spec.loader.exec_module(base)
check, sha, read = base.check, base.sha, base.ref.blob_at

DIGEST = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
WINDOW_PREFIX = "node115-re004-spot-iterator-"
OUTER, DROP, POLL, CONVERT, TREE = 0x22b3d40, 0x2313440, 0x2315e80, 0x23e0c90, 0x2444c50
COPY, LOCATION, BOUNDS, RESUME, CLEANUP = 0x64df508, 0x642d210, 0x64df620, 0x63f0a50, 0x64df4c0
FIND, MAP_LOCATION = 0x26f5c10, 0x644ac08
DEST = {
    POLL: [TREE, TREE, FIND, TREE] * 3 + [DROP] + [MAP_LOCATION, BOUNDS] * 2 + [RESUME] * 4,
    OUTER: [POLL, COPY, CONVERT, DROP, POLL, POLL, LOCATION, BOUNDS, COPY, RESUME],
    DROP: [TREE] * 5 + [RESUME, CLEANUP, CLEANUP],
}
ROLES = {
    FIND: (4, "5probe4find"), MAP_LOCATION: (2, ".data.rel.ro"),
    POLL: (4, "and_then_or_clear"), CONVERT: (4, "7convert"),
    DROP: (4, "drop_in_place"), TREE: (4, "dying_next"),
    COPY: (9, "memcpy"), LOCATION: (2, ".data.rel.ro"),
    BOUNDS: (9, "panic_bounds_check"), CLEANUP: (9, "panic_in_cleanup"),
    RESUME: (4, "_Unwind_Resume"),
}


def build_delta(records, bodies_sha, census_sha):
    code, evidence = [str((HERE / f).relative_to(ROOT)) for f in ("bodies.bin", "census.json")]
    windows = []
    for i, ((start, size, label), r) in enumerate(zip([
        (OUTER, 447, "Spot metadata iterator, descriptor rollover and inner replacement"),
        (POLL, 1536, "Spot metadata iterator, owned order lookup and opposite-side token filter"),
    ], records, strict=True)):
        check(r["start"] == start and r["end"] == start + size and r["relocation_qualified"],
              "complete qualified extent")
        windows.append(dict(
            id=WINDOW_PREFIX + f"{start:x}", component="assets", target="node115",
            label=label, start=start, end=r["end"], target_body_sha256=r["target_body_sha256"],
            source=dict(path=code, offset=r["source_offset"], length=size, encoding="binary",
                        body_sha256=r["source_body_sha256"]),
            source_kind="first-party clean-room rebuild",
            boundary_basis="Complete #115 FDE and ThinLTO STT_FUNC with matching CFI and LSDA",
            evidence=evidence,
            relocations=dict(path=evidence, pointer=["records", i, "relocations"])))
    return dict(windows=windows, evidence_sha256={code: bodies_sha, evidence: census_sha})


def frames(im, obj, f, name):
    eh = obj.get_section_by_name(".eh_frame").data()
    syms = obj.get_section_by_name(".symtab")
    refs = {}
    for r in obj.get_section_by_name(".rela.eh_frame").iter_relocations():
        s = syms.get_symbol(r["r_info_sym"])
        check((r["r_info_type"], r["r_addend"]) == (2, 0), "frame relocation")
        refs[r["r_offset"]] = s.name or obj.get_section(s["st_shndx"]).name
    start, = [pos - 8 for pos, label in refs.items() if label == ".text." + name]
    cie = start + 4 - struct.unpack_from("<I", eh, start + 4)[0]
    check(refs[cie+19] == "DW.ref.rust_eh_personality", "personality")
    a, b = eh[cie:cie+32], read(im, f["cie"], 32)
    check(a[:19] + a[23:] == b[:19] + b[23:], "CIE")
    size = 4 + struct.unpack_from("<I", eh, start)[0]
    dst_size = 4 + struct.unpack("<I", read(im, f["fde"], 4))[0]
    src, dst = eh[start:start+size], read(im, f["fde"], dst_size)
    padding = 4 if f["start"] == OUTER else 0
    check(size == dst_size + padding and src[dst_size:] == bytes(padding), "FDE padding")
    check(src[12:17] == dst[12:17] and src[21:dst_size] == dst[21:], "CFI")
    check(struct.unpack_from("<I", src, 12)[0] == f["end"] - f["start"], "range")
    check(refs[start+17] == ".gcc_except_table." + name, "LSDA reference")
    table = obj.get_section_by_name(refs[start+17]).data()
    check(table == read(im, f["lsda"], len(table)), "LSDA")
    return dict(extra_source_cfa_nops=padding, source_fde=src.hex(), target_fde=dst.hex(), source_cie=a.hex(),
                target_cie=b.hex(), lsda=table.hex())


def placed(body, va, masks, target):
    data = bytearray(body)
    for m, dest in zip(masks, DEST[va], strict=True):
        off = m["offset"]
        struct.pack_into("<i", data, off, dest + m["addend"] - va - off)
    check(data == target, "placement")


def analyze(im, obj, f, name, offset):
    va = f["start"]
    sym, = obj.get_section_by_name(".symtab").get_symbol_by_name(name)
    sec = obj.get_section(sym["st_shndx"])
    body = sec.data()
    check(sym["st_info"]["type"] == "STT_FUNC" and sym["st_value"] == 0
          and sec.name == ".text." + name and sym["st_size"] == len(body) == f["end"]-va,
          "STT_FUNC extent")
    target = read(im, va, len(body))
    a, b = base.decode(target, va), base.decode(body, 0)
    offsets = {i.address for i in b}
    check([i.address-va for i in a] == [i.address for i in b], "instruction starts")
    refs = base.references(obj, name)
    edges, masks, branches, indirect = [], [], [], []
    names = {}
    for i in b:
        if i.group(cs.CS_GRP_JUMP):
            check(i.operands[0].imm in offsets, "internal branch")
            branches.append([i.address, i.mnemonic, i.operands[0].imm])
        if i.mnemonic == "call" and i.operands[0].type == cs.x86.X86_OP_IMM:
            check(i.imm_size == 4, "call width")
            off = i.address + i.imm_offset
        elif any(op.type == cs.x86.X86_OP_MEM and op.mem.base == cs.x86.X86_REG_RIP
                 for op in i.operands):
            check(i.disp_size == 4, "rip width")
            off = i.address + i.disp_offset
        else:
            if i.mnemonic == "call":
                indirect.append([i.address, i.op_str])
            continue
        check(off+4 == i.address+i.size and body[off:off+4] == bytes(4), "operand")
        kind, addend, symbol = refs.pop(off)
        label = symbol.name or obj.get_section(symbol["st_shndx"]).name
        dest = DEST[va][len(edges)]
        expected_kind, role = ROLES[dest]
        check(kind == expected_kind and addend == -4 and role in label, "role")
        check(names.setdefault(dest, label) == label, "repeated symbol")
        binding = {}
        if dest in (COPY, RESUME):
            binding = base.bind(im, obj, [obj], dest, (kind, addend, symbol))
        elif dest in (BOUNDS, CLEANUP):
            expected = {BOUNDS: 0x1680cbf, CLEANUP: 0x1680cab}[dest]
            check(im.relative()[dest] == expected, "GOT")
            binding["resolved"] = hex(expected)
        elif dest in (LOCATION, MAP_LOCATION):
            loc = im.location(dest, im.relative())
            if dest == LOCATION:
                check(loc == ("l1/src/spot_meta.rs", 590, 25), "bounds location")
            else:
                check(loc[0].endswith("/indexmap/src/map.rs") and loc[1:] == (762, 26),
                      "map location")
                loc = ("indexmap/src/map.rs", 762, 26)
            binding["target_location"] = loc
            data = base.contents(obj, symbol, [obj])
            length, line, col = struct.unpack_from("<QII", data, 8)
            check(length and line and col, "probe location")
            binding["probe_location"] = [length, line, col]
        else:
            binding["target_extent"] = im.exact_fde(dest)
        masks.append(dict(offset=off, width=4, kind=kind, addend=addend))
        edges.append(dict(site=hex(va+i.address), label=label, target=hex(dest), binding=binding))
    check(not refs, "unused relocation")
    if va == OUTER:
        check(indirect == [[0x111, "r14"], [0x12e, "r14"]], "copy calls")
        writes = [i.address for i in b if i.address <= 0x12e and
                  any(i.reg_name(r) in ("r14", "r14d", "r14w", "r14b") for r in i.regs_access()[1])]
        check(writes == [0x42] and masks[1]["offset"] == 0x45, "memcpy register")
    else:
        check(not indirect, "unexpected indirect calls")
    stats = base.compare(body, target, masks)
    check(stats["relocation_qualified"], "unmasked differences")
    placed(body, va, masks, target)
    for n in range(len(body)):
        changed = bytearray(target)
        changed[n] ^= 1
        try:
            placed(body, va, masks, changed)
        except ValueError:
            continue
        raise ValueError("accepted byte change")
    return body, dict(**f, **stats, name=name, source_offset=offset,
                      source_body_sha256=sha(body), target_body_sha256=sha(target),
                      relocations=masks, edges=edges, instructions=len(a), branches=branches,
                      register_calls=indirect, unwind=frames(im, obj, f, name),
                      rejected_single_bit_changes=len(body))


def poll_checks(code):
    # Check all three copies directly. The two front paths share registers.
    rows = base.decode(code, POLL)
    ops = {i.address: f"{i.mnemonic} {i.op_str}" for i in rows}
    paths = []
    for start, end, retry, book, size, panic in [
        (0x2315f1b, 0x231600a, 0x2315ee0, "r13", "rbp", 0x2316418),
        (0x231611b, 0x231620a, 0x23160e0, "r13", "rbp", 0x2316418),
        (0x23162c1, 0x23163a7, 0x2316280, "rbp", "rbx", 0x231642e),
    ]:
        path = [ops[i.address] for i in rows if start <= i.address < end and i.mnemonic != "nop"]
        miss = hex(retry)
        expected = [
            f"mov {size}, qword ptr [{book} + 0x10]", f"test {size}, {size}", "je "+miss,
            f"cmp {size}, 1", "jne " + hex(start + (0x35 if book == "r13" else 0x2f)),
            f"mov rax, qword ptr [{book} + 8]", "cmp rsi, qword ptr [rax + 8]", "jne "+miss,
            "xor edx, edx", "lea rcx, [rdx + rdx*2]", "mov rcx, qword ptr [rax + rcx*8 + 0x10]",
            f"cmp rcx, qword ptr [{book} + 0x90]", "jae "+miss,
            "jmp " + hex(start + (0x7d if book == "r13" else 0x79)),
            "movabs rax, 0xf1357aea2e62a9c5", "imul rsi, rax", "rol rsi, 0x14", f"mov rdi, {book}",
            "mov rdx, r12" if book == "r13" else "lea rdx, [rsp + 0x18]",
            "call 0x26f5c10", "test al, 1", "je "+miss, f"cmp rdx, {size}", "jae "+hex(panic),
            f"mov rax, qword ptr [{book} + 8]", "lea rcx, [rdx + rdx*2]",
            "mov rcx, qword ptr [rax + rcx*8 + 0x10]", f"cmp rcx, qword ptr [{book} + 0x90]",
            "jae "+miss, f"mov rax, qword ptr [{book} + 0x88]", "imul rcx, rcx, 0x110",
            "cmp dword ptr [rax + rcx], 2", "je "+miss, "add rax, rcx",
            "movdqu xmm0, xmmword ptr [rax + 0xf8]", "movd xmm1, dword ptr [rax + 0x108]",
            "movd xmm2, dword ptr [rsp + 0x10]", "pcmpeqb xmm0, xmmword ptr [rsp]",
            "pcmpeqb xmm2, xmm1", "pand xmm0, xmm2", "pmovmskb ecx, xmm0", "cmp ecx, 0xffff",
            "jne "+miss, "movzx ecx, byte ptr [rax + 0xd2]", "xor ecx, 1",
            "mov rcx, qword ptr [r14 + rcx*8 + 0x138]", "cmp rcx, qword ptr [r14 + 0x148]",
            "jne "+miss,
        ]
        if end != 0x23163a7:
            expected.append("jmp 0x23163a7")
        check(path == expected, "poll order path " + hex(start))
        paths.append(dict(start=hex(start), end=hex(end), retry=miss, instructions=len(path)))
    for addr, expected in {
        0x2316039: "mov rax, qword ptr [r14 + 0xd0]",
        0x231604a: "mov qword ptr [r14 + 0xd0], 2",
        0x23163a7: "mov rdx, qword ptr [r14 + 0x150]",
        0x23163ae: "mov rcx, qword ptr [rax + 0xf0]",
        0x23163b5: "mov eax, 1", 0x23163ed: "call 0x2313440",
        0x23163f2: "mov qword ptr [r14], 3", 0x23163f9: "xor eax, eax",
        0x23163fb: "mov qword ptr [r12], rax", 0x23163ff: "mov qword ptr [r12 + 8], rdx",
        0x2316404: "mov qword ptr [r12 + 0x10], rcx",
    }.items():
        check(ops.get(addr) == expected, "poll state " + hex(addr))
    return paths


def helper_gaps(im, objects):
    symbols = [s for obj in objects for s in obj.get_section_by_name(".symtab").iter_symbols()
               if s["st_info"]["type"] == "STT_FUNC" and s["st_size"]]
    gaps = []
    for addr, role in [(CONVERT, "7convert"),
                       (TREE, "dying_next"), (0x26f5c10, "5probe4find")]:
        sym, = [s for s in symbols if role in s.name]
        start, end = im.exact_fde(addr)
        code = read(im, start, end-start)
        gaps.append(dict(start=hex(start), end=hex(end), target_bytes=end-start,
                         target_sha256=sha(code), probe_bytes=sym["st_size"], role=role))
    return gaps


def check_paths(rec, code):
    rec["paths"] = poll_checks(code)
    corrupt = [0x2315f52, 0x2315fed+2, 0x23161a2, 0x23161ee+1,
               0x2316365+5, 0x231638f+2, 0x23163b1]
    for site in corrupt:
        damaged = bytearray(code)
        damaged[site-POLL] ^= 1
        try:
            poll_checks(damaged)
        except ValueError:
            continue
        raise ValueError(f"poll mutation accepted: {site:#x}")
    rec["rejected_bit_flips"] = list(map(hex, corrupt))


def run(path):
    im = base.ref.x.load_image(expected=DIGEST)
    fs = {r["start"]: r for r in base.eh_frame_records(im.blob, im.sections)[1]
          if r["start"] in DEST}
    objects = [ELFFile(io.BytesIO(p.read_bytes())) for p in sorted(path.glob("probe.probe*.rcgu.o"))]
    obj, = [o for o in objects if any("8rollover" in s.name for s in o.iter_sections())]
    names = [s.name[6:] for s in obj.iter_sections() if s.name.startswith(".text.")]
    outer, = [n for n in names if "8rollover" in n]
    drop, = [n for n in names if "drop_in_place" in n and "option..Option" in n and "filter_map..FilterMap" in n]
    data, rec = analyze(im, obj, fs[OUTER], outer, 0)
    poll, = [n for n in names if "and_then_or_clear" in n]
    inner, result = analyze(im, obj, fs[POLL], poll, len(data))
    helper, aux = analyze(im, obj, fs[DROP], drop, len(data) + len(inner))
    check_paths(result, read(im, POLL, len(inner)))
    result["callers"] = base.callers(im, POLL, [0x22b3d5e, 0x22b3e79, 0x22b3eb0])
    aux["callers"] = base.callers(im, DROP, [
        0x22b3e57, 0x22fe95e, 0x22fe986, 0x23163ed, 0x235984d,
        0x235985c, 0x235988e, 0x23598a0, 0x23598ed, 0x2359909])
    for edge in rec["edges"]:
        if edge["target"] == hex(POLL):
            check(edge["label"] == ".text." + poll, "same poll")
    check(result["edges"][12]["label"] == ".text." + drop, "poll destructor")
    check(rec["edges"][3]["label"] == ".text." + drop, "same destructor")
    rec["callers"] = base.callers(im, OUTER, [0x235972c, 0x23597cc])
    return data + inner + helper, dict(target=DIGEST, captured_binary_executed=False,
                               helper_gaps=helper_gaps(im, objects), records=[rec, result],
                               unregistered_dependency=aux)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("directory", type=Path)
    parser.add_argument("--generate", action="store_true")
    args = parser.parse_args()
    bodies, report = run(args.directory)
    for file, data in [("bodies.bin", bodies), ("census.json", (json.dumps(report, indent=2,
                        sort_keys=True)+"\n").encode())]:
        if args.generate:
            (HERE/file).write_bytes(data)
        check((HERE/file).read_bytes() == data, file)
        print(file, sha(data))
    print("RE-004 #3908 Linux x86-64 node #115", DIGEST)
    for row in [*report["records"], report["unregistered_dependency"]]:
        print(hex(row["start"]), row["bytes"], "bytes,", row["instructions"], "instructions,",
              row["raw_equal_bytes"], "raw equal,", len(row["relocations"]), "relocations,",
              row["rejected_single_bit_changes"], "changes rejected")
