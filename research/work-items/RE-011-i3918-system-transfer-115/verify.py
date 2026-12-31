#!/usr/bin/env python3
"""Compare whole x86-64 system transfer and row-cleanup FDEs without executing the node."""
import argparse
import hashlib
import json
from pathlib import Path
import struct
import sys

import capstone as cs
from capstone.x86 import X86_REG_RIP
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
PACKET = Path("research/work-items") / HERE.name
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
# The final three callees already have registered windows. Do not propose them again.
CASES = [
    (0x38C0510, 0x38C1033, "", "encode_request", 52, 2647, [493, 862]),
    (0x43566C0, 0x4356A47, "row-", "SystemRow", 16, 839, [590]),
    (0x38FA050, 0x38FA088, "", "7Encoder", 2, 48, None),
    (0x4354570, 0x435464C, "row-", "Receipt", 6, 196, None),
    (0x3D8E8D0, 0x3D8E909, "row-", "log..Log", 1, 53, None),
]
GOT = {
    "handle_error": (0x64DF498, 0x141E264),
    "_rjem_malloc": (0x64DF480, 0x6355830),
    "_rjem_sdallocx": (0x64DF4A0, 0x635DE30),
    "grow_one": (0x64DF8E0, 0x14502D0),
    "memcpy": (0x64DF508, "memcpy"),
    "memset": (0x64DF750, "memset"),
    "panic_const_add_overflow": (0x64DF520, 0x1681DA0),
    "panic_const_mul_overflow": (0x64DF870, 0x1681DC0),
    "expect_failed": (0x64DF770, 0x1680BD0),
    "panic_in_cleanup": (0x64DF4C0, 0x1680CAB),
}
DIRECT = {
    "do_reserve_and_handle": 0x43BD910, "_Unwind_Resume": 0x63F0A50,
    "7Encoder": 0x38FA050, "Receipt": 0x4354570, "log..Log": 0x3D8E8D0,
}
# Each tuple names an independently checked target location and the model call site.
LOCATIONS = {
    0x646E218: ("abi/encoder.rs", 104, 22, "abi/encoder.rs", 104, 22),
    0x646E230: ("abi/encoder.rs", 104, 13, "abi/encoder.rs", 104, 13),
    0x646E248: ("utils.rs", 28, 5, "utils.rs", 28, 5),
    0x646E260: ("abi/encoder.rs", 85, 44, "abi/encoder.rs", 85, 44),
    0x646E278: ("types/function.rs", 59, 9, "main.rs", 35, 23),
}
TABLE = 0x7C9CA8
ADDS = [0x2B, 0x13C, 0x4F, 0xAA]
CALLERS = {0x434CA7B: 0x38C0510, 0x434CE85: 0x43566C0, 0x434CECB: 0x43566C0, 0x434CF3F: 0x43566C0}


def check(ok, detail):
    if not ok:
        raise ValueError(detail)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def encode(x):
    return (json.dumps(x, separators=(",", ":"), sort_keys=True) + "\n").encode()


def extract(path, key):
    """Read the actual full STT_FUNC, all its relocations, and referenced constants."""
    with path.open("rb") as f:
        obj = ELFFile(f)
        check(obj["e_type"] == "ET_REL" and obj["e_machine"] == "EM_X86_64", path)
        syms = obj.get_section_by_name(".symtab")
        sym, = [s for s in syms.iter_symbols()
                if s["st_info"]["type"] == "STT_FUNC" and key in s.name and s["st_size"]]
        text = obj.get_section(sym["st_shndx"])
        check(sym["st_value"] == 0 and sym["st_size"] == text.data_size, sym.name)
        rels, data = [], {}
        for r in obj.get_section_by_name(".rela" + text.name).iter_relocations():
            s = syms.get_symbol(r["r_info_sym"])
            sec = obj.get_section(s["st_shndx"]) if isinstance(s["st_shndx"], int) else None
            name = s.name or sec.name
            kind, off = r["r_info_type"], r["r_offset"]
            check(kind in (2, 4, 9) and r["r_addend"] == -4, off)
            rels.append(dict(offset=off, kind=kind, symbol=name, width=4, addend=-4))
            if kind != 2:
                continue
            raw = sec.data()[s["st_value"]:]
            if name.startswith(".LCPI"):
                value = dict(constant=raw[:16].hex())
            elif name.startswith(".rodata.") and key == "SystemRow":
                tab = obj.get_section_by_name(".rela" + sec.name)
                entries = list(tab.iter_relocations())
                check(raw == bytes(16) and len(entries) == 4, "compiler table")
                for i, t in enumerate(entries):
                    check(t["r_info_type"] == 2 and t["r_offset"] == i*4 and
                          syms.get_symbol(t["r_info_sym"])["st_shndx"] == sym["st_shndx"], i)
                value = dict(table_addends=[x["r_addend"] for x in entries])
            elif name.startswith(".rodata."):
                value = dict(constant=raw.hex())
            else:
                check(len(raw) == 24, name)
                length, line, col = struct.unpack_from("<QII", raw, 8)
                ref, = obj.get_section_by_name(".rela" + sec.name).iter_relocations()
                check(ref["r_info_type"] == 1 and ref["r_offset"] == 0, name)
                source = syms.get_symbol(ref["r_info_sym"])
                pos = source["st_value"] + ref["r_addend"]
                file = obj.get_section(source["st_shndx"]).data()[pos:pos+length].decode()
                value = dict(location=[file.rsplit("src/", 1)[-1], line, col])
            data[str(off)] = value
        return text.data(), dict(symbol=sym.name, relocations=rels, compiler_data=data)


def disassemble(raw):
    decoder = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
    decoder.detail = True
    ops = list(decoder.disasm(raw, 0))
    check(sum(op.size for op in ops) == len(raw), "incomplete instruction stream")
    fields, branches, indirect = {}, [], []
    for op in ops:
        if op.mnemonic.startswith("j") and op.operands[0].type == cs.CS_OP_IMM:
            branches.append([op.address, op.mnemonic, op.operands[0].imm])
        if op.mnemonic == "call" and op.operands[0].type == cs.CS_OP_IMM:
            check(op.imm_size == 4, op.address)
            fields[op.address + op.imm_offset] = "direct"
        elif any(o.type == cs.CS_OP_MEM and o.mem.base == X86_REG_RIP for o in op.operands):
            check(op.disp_size == 4, op.address)
            fields[op.address + op.disp_offset] = "rip"
        elif op.mnemonic in ("call", "jmp") and op.operands[0].type != cs.CS_OP_IMM:
            indirect.append([op.address, op.mnemonic, op.op_str])
    return dict(instructions=len(ops), branches=branches, register_indirect=indirect), fields


def addresses(start, body, relocs):
    return [start + r["offset"] + 4 + struct.unpack_from("<i", body, r["offset"])[0] for r in relocs]


def verify_edges(start, refs, read, dynamic, imported):
    edges = []
    for r, dest in zip(refs["relocations"], refs["destinations"], strict=True):
        sym, kind = r["symbol"], r["kind"]
        if kind == 9:
            key, = [k for k in GOT if k in sym]
            expected, callee = GOT[key]
            if isinstance(callee, str):
                check(imported[dest] == callee, key)
            else:
                check(dynamic[dest] == callee, key)
            check(dest == expected, sym)
            edges.append([hex(dest), hex(callee) if isinstance(callee, int) else callee])
        elif kind == 4:
            key, = [k for k in DIRECT if k in sym]
            check(DIRECT[key] == dest, sym)
            edges.append([hex(dest), key])
        else:
            value = refs["compiler_data"][str(r["offset"])]
            if "table_addends" in value:
                check(dest == TABLE and value["table_addends"] == ADDS, sym)
                targets = [start + a - 4*i for i, a in enumerate(ADDS)]
                check(targets == [dest + x for x in struct.unpack("<4i", read(dest, 16))], targets)
                check(targets == [0x43566EB, 0x43567F8, 0x4356707, 0x435675E], "jump table")
                edges.append([hex(dest), [hex(t) for t in targets]])
            elif "constant" in value:
                expected = {0x450F20: bytes([0x22])*16, 0x79EBD7: b"no current suffix offset"}[dest]
                check(read(dest, len(expected)) == expected == bytes.fromhex(value["constant"]), sym)
                edges.append([hex(dest), expected.hex()])
            else:
                filename, line, column, *model = LOCATIONS[dest]
                length, n, col = struct.unpack("<QII", read(dest+8, 16))
                name = read(dynamic[dest], length).decode().rsplit("alloy-sol-types/src/", 1)[-1]
                check((name, n, col) == (filename, line, column) and model == value["location"], sym)
                edges.append([hex(dest), [name, n, col], model])
    return edges


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--root", type=Path, default=Path.cwd())
    parser.add_argument("--objects", type=Path, help="directory from build.sh")
    parser.add_argument("--emit", action="store_true", help="regenerate packet files from both builds")
    parser.add_argument("--proposals", type=Path, help="write candidate entries outside the registry")
    args = parser.parse_args()
    check(not args.emit or args.objects, "regeneration needs compiler objects")
    sys.path.insert(0, str(args.root / "tools"))
    from byte_progress import compare
    from elf_index import sections
    from fde_extents import eh_frame_records

    data = (args.root / "artifacts/node/115/hl-node").read_bytes()
    check(sha(data) == SHA, "digest")
    secs = sections(data)
    _, fdes = eh_frame_records(data, secs)
    secs = {s["name"]: s for s in secs if s["flags"] & 2 and s["type"] != 8}

    def read(va, n):
        sec, = [s for s in secs.values() if s["address"] <= va and va+n <= s["address"]+s["size"]]
        off = sec["offset"] + va - sec["address"]
        return data[off:off+n]

    def section(name):
        s = secs[name]
        return read(s["address"], s["size"])

    dynamic, imported = {}, {}
    for table in (".rela.dyn", ".rela.plt"):
        for slot, info, add in struct.iter_unpack("<QQq", section(table)):
            if info == 8:
                dynamic[slot] = add
            if info & 0xFFFFFFFF in (6, 7):
                strings = section(".dynstr")
                pos, = struct.unpack_from("<I", section(".dynsym"), (info >> 32)*24)
                imported[slot] = strings[pos:strings.index(0, pos)].decode()
    plt = read(0x63F0A50, 6)
    check(plt[:2] == b"\xff\x25" and imported[0x63F0A56 + struct.unpack_from("<i", plt, 2)[0]]
          == "_Unwind_Resume", "PLT")
    for call, expected in CALLERS.items():
        raw = read(call, 5)
        check(raw[0] == 232 and call + 5 + struct.unpack_from("<i", raw, 1)[0] == expected, hex(call))

    rec_path = HERE / "records.json"
    previous = json.loads(rec_path.read_bytes())["records"] if not args.objects else None
    records, windows = [], []
    archive, controls = bytearray(), bytearray()
    for idx, (start, end, prefix, key, count, raw_count, changed) in enumerate(CASES):
        fde, = [f for f in fdes if f["start"] == start]
        check(fde["end"] == end, hex(start))
        target = read(start, end-start)
        if args.objects:
            first, second, bad = (args.objects / (prefix+n+".o") for n in ("first", "second", "control"))
            check(first.read_bytes() == second.read_bytes(), "different objects")
            body, info = extract(first, key)
            check((body, info) == extract(second, key), "different functions")
            if changed:
                control, control_info = extract(bad, key)
                check([(r["offset"], r["kind"]) for r in control_info["relocations"]] ==
                      [(r["offset"], r["kind"]) for r in info["relocations"]], "control fields")
        else:
            old = previous[idx]
            body = (HERE / "bodies.bin").read_bytes()[len(archive):len(archive)+len(target)]
            info = {k: old[k] for k in ("symbol", "relocations", "compiler_data")}
            if changed:
                control = (HERE / "controls.bin").read_bytes()[len(controls):len(controls)+len(target)]
        rels = info["relocations"]
        check(len(rels) == count and all(r["kind"] in (2, 4, 9) and r["width"] == 4 and
              r["addend"] == -4 and body[r["offset"]:r["offset"]+4] == bytes(4) for r in rels), key)
        detail, fields = disassemble(body)
        check((detail, fields) == disassemble(target), "branches or indirect operands")
        check(fields == {r["offset"]: "direct" if r["kind"] == 4 else "rip" for r in rels}, key)
        info["destinations"] = addresses(start, target, rels)
        info["edges"] = verify_edges(start, info, read, dynamic, imported)
        result = compare(body, target, rels)
        check(result["relocation_qualified"] and result["raw_equal_bytes"] == raw_count, key)
        item = dict(start=start, end=end, fde=fde, source_offset=len(archive), length=len(body),
                    source_body_sha256=sha(body), target_body_sha256=sha(target), comparison=result,
                    **detail, **info)
        records.append(item)
        archive.extend(body)
        print(hex(start), key, len(body), detail["instructions"], "instructions",
              len(rels), "relocations", raw_count, "raw", result["equal_non_relocation_bytes"], "comparable")
        if not changed:
            continue
        neg = compare(control, target, rels)
        check(neg["non_relocation_difference_offsets"] == changed and not neg["relocation_qualified"], neg)
        item["control"] = dict(offset=len(controls), sha256=sha(control), comparison=neg)
        controls.extend(control)

        # Every single-byte mutation must break body equality or a decoded edge.
        mask = {r["offset"]+j for r in rels for j in range(4)}
        for pos in range(len(body)):
            mutant = bytearray(target)
            mutant[pos] ^= 1
            same = compare(body, mutant, rels)["relocation_qualified"]
            check(same == (pos in mask), pos)
            check(not same or addresses(start, mutant, rels) != info["destinations"], pos)
        print("rejected byte mutations", len(body), "source control differences", changed)
        label = ("HyperEVM native, ERC-20 and destination request encoder" if not prefix else
                 "HyperEVM system transaction and optional receipt drop glue")
        proposal = dict(id=f"node115-i3918-system-{start:x}", target="node115", component="evm",
                        start=start, end=end, label=label, evidence=str(PACKET / "records.json"),
                        source_kind="rustc 1.95.0 ThinLTO unplaced compiler section",
                        boundary_basis="Full .eh_frame FDE and STT_FUNC, all PC-relative fields checked",
                        target_body_sha256=sha(target),
                        source=dict(path=str(PACKET / "bodies.bin"), encoding="binary",
                                    offset=item["source_offset"], length=len(body), body_sha256=sha(body)),
                        relocations=dict(path=str(PACKET / "records.json"),
                                         pointer=["records", idx, "relocations"]))
        if prefix:
            proposal["dependency"] = "rust-core"
        windows.append(proposal)
    results = dict(target_sha256=SHA, calls={hex(k): hex(v) for k, v in CALLERS.items()}, records=records)
    for path, payload in [(rec_path, encode(results)), (HERE/"bodies.bin", archive),
                          (HERE/"controls.bin", controls)]:
        if args.emit:
            path.write_bytes(payload)
        else:
            check(path.read_bytes() == payload, path)
    if args.proposals:
        args.proposals.write_bytes(encode(dict(schema_version=1, windows=windows)))


if __name__ == "__main__":
    main()
