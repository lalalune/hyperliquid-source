#!/usr/bin/env python3
"""Verify the 37 linker operands of node #115 create_perp_dex (#3920). Static only."""
import argparse
import hashlib
import importlib.util
import io
import json
from pathlib import Path
import struct
import sys
import tempfile

import capstone
from capstone import x86
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
SOURCE = HERE.with_name("RE-007-node115-dex-registry-create-perp-dex-4469de0")
sys.path.insert(0, str(ROOT / "tools"))
import byte_progress as bp  # noqa: E402
import unwind_compare_115 as uc  # noqa: E402
import unwind_registry as ur  # noqa: E402

spec = importlib.util.spec_from_file_location("dex_4469de0_source", SOURCE / "verify.py")
probe = importlib.util.module_from_spec(spec)
spec.loader.exec_module(probe)
START = 0x4469DE0
END = 0x446A859
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
OBJECT_BODY = "4cb845fc369d5ad48553c4535d70c77366e18d428ba50f2a17bf73f4a9b4f19a"
ORIGINAL = "d7bab13a5bc2c7920350054289faf6f3ea07e469cdbe2bc0e740fbbc4f2a5f1f"
SHARD = "research/byte-windows/dex-registry-create-perp-dex-4469de0.json"
FIELDS = ("offset", "kind", "addend", "symbol", "width")

# Reviewed layout of the 25 compiler symbols in the pinned image. Addresses
# are symbol bases for PC32, callees for PLT32 and slot addresses for GOTPCREL.
# These are inputs to placement, not inferred linker output from our probe.
LAYOUT = {
    "jemalloc_malloc": 0x64DF480,
    "rodata_too_many_perp_dexs": 0x7D22F8,
    "check_deployer": 0x64E7C58,
    "jemalloc_sdallocx": 0x64DF4A0,
    "vec_token_from_iter": 0x3D71740,
    "check_perp_dex_short_name": 0x64E5FE8,
    "core_fmt_usize_display": 0x64DF6C8,
    "rodata_full_name_max_len_fmt": 0x436B93,
    "alloc_fmt_format_inner": 0x64DF6E8,
    "rodata_collateral_unsupported": 0x7D22C3,
    "dex_name_error_to_l1_error": 0x446A860,
    "check_duplicate_perp_dex_name": 0x64E7D18,
    "rodata_duplicate_perp_dex_name": 0x7D22E1,
    "l1map_subdeployer_entry": 0x3CC80A0,
    "l1entry_subdeployer_or_default": 0x3F195E0,
    "btreemap_user_insert": 0x3901520,
    "clearinghouse_new": 0x64EAAA0,
    "funding_tracker_new": 0x64EAAA8,
    "libc_memcpy": 0x64DF508,
    "slot_new": 0x38B4BF0,
    "alloc_raw_vec_handle_error": 0x64DF498,
    "drop_clearinghouse": 0x44E2FC0,
    "core_panic_in_cleanup": 0x64DF4C0,
    "drop_subdeployers_l1map": 0x44E4FC0,
    "unwind_resume_plt": 0x63F0A50,
}


def require(ok, message):
    if not ok:
        raise ValueError(message)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def encoded(data):
    return (json.dumps(data, indent=2, sort_keys=True) + "\n").encode()


def read_object(raw, rec):
    """Re-read STT_FUNC, SHT_RELA, local symbol payloads and unwind directly from rustc's object."""
    elf = ELFFile(io.BytesIO(raw))
    require(elf["e_type"] == "ET_REL" and elf["e_machine"] == "EM_X86_64", "compiler object")
    symbols = elf.get_section_by_name(".symtab")
    fn, = symbols.get_symbol_by_name(rec["symbol"])
    sh, start, size = (fn[k] for k in ("st_shndx", "st_value", "st_size"))
    require(fn["st_info"]["type"] == "STT_FUNC" and size == END - START, "compiler symbol")
    text = elf.get_section(sh).data()[start:start + size]
    require(digest(text) == OBJECT_BODY, "unplaced compiler bytes")
    fields = []
    for section in elf.iter_sections():
        if section["sh_type"] != "SHT_RELA" or section["sh_info"] != sh:
            continue
        table = elf.get_section(section["sh_link"])
        for rel in section.iter_relocations():
            offset = rel["r_offset"] - start
            if not 0 <= offset < size:
                continue
            key = rel["r_info_sym"]
            sym = table.get_symbol(key)
            kind, addend = rel["r_info_type"], rel["r_addend"]
            name = sym.name or elf.get_section(sym["st_shndx"]).name
            row = dict(offset=offset, kind=kind, addend=addend, symbol=name, width=4, index=key)
            if kind == 2:
                data = elf.get_section(sym["st_shndx"])
                require(data.name.startswith(".rodata"), "PC32 outside .rodata")
                base, length = sym["st_value"], sym["st_size"]
                start_at = base + addend + 4
                stop = base + length if length else data["sh_size"]
                require(base <= start_at < stop <= data["sh_size"], "constant extent")
                row["rodata_hex"] = data.data()[start_at:stop].hex()
            fields.append(row)
    fields.sort(key=lambda r: r["offset"])
    obj = uc.Object(raw)
    frame = obj.frame(sh, start)
    return dict(symbol=rec["symbol"], body_sha256=digest(text), fields=fields,
                unwind={k: (v.hex() if isinstance(v, bytes) else v)
                        for k, v in frame.items() if k in uc.FIELDS})


def instructions(code):
    """Decode operands without consulting the ELF field list."""
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    md.detail = True
    fields = {}
    count = 0
    end = START
    for ins in md.disasm(code, START):
        end = ins.address + ins.size
        count += 1
        for op in ins.operands:
            if op.type == x86.X86_OP_MEM and op.mem.base == x86.X86_REG_RIP:
                at, width = ins.disp_offset, ins.disp_size
                kind = {"mov": 9, "call": 9, "lea": 2, "movups": 2}[ins.mnemonic]
            elif op.type == x86.X86_OP_IMM and (ins.group(capstone.CS_GRP_CALL) or
                                                 ins.group(capstone.CS_GRP_JUMP)):
                if START <= op.imm < END:
                    continue
                require(ins.mnemonic == "call", "outside jump")
                at, width, kind = ins.imm_offset, ins.imm_size, 4
            else:
                continue
            require(width == 4 and at + width == ins.size, "operand boundary")
            fields[ins.address - START + at] = kind
    require(count == 495 and end == END and len(fields) == 37, "instruction coverage")
    return fields


def check_plt(view, address):
    """The FDE range alone does not identify the imported _Unwind_Resume stub."""
    stub = view.read_va(address, 16)
    require(stub[:2] == b"\xff\x25", "PLT entry")
    slot = address + 6 + struct.unpack_from("<i", stub, 2)[0]
    elf = ELFFile(io.BytesIO(view.data))
    section = elf.get_section_by_name(".rela.plt")
    rel, = (row for row in section.iter_relocations() if row["r_offset"] == slot)
    sym = elf.get_section(section["sh_link"]).get_symbol(rel["r_info_sym"])
    require(rel["r_info_type"] == 7 and sym.name == "_Unwind_Resume", "PLT symbol")
    return slot


def place(view, source, record, obj, layout=LAYOUT):
    """Compute S+A-P, L+A-P or GOT(S)+A-P. Never copy a target operand."""
    require(obj["symbol"] == record["symbol"] and obj["body_sha256"] == OBJECT_BODY, "object identity")
    require(digest(source) == OBJECT_BODY, "source body")
    expected = view.read_va(START, END - START)
    fields = instructions(expected)
    rels = record["relocations"]
    # Use the reviewed destinations as layout inputs. Check the complete original
    # annotations too, including outcomes that would not change a displacement.
    bound = probe.verify_relocation_bindings(view, expected, rels)
    require(bound == rels, "recorded destination or role")
    require(len(obj["fields"]) == len(rels) == len(fields), "field count")
    placed = bytearray(source)
    symbols = {}
    output = []
    for field, row in zip(obj["fields"], rels):
        off = field["offset"]
        require(all(field[k] == row[k] for k in FIELDS), "compiler field mismatch")
        require(fields.pop(off, None) == field["kind"], "instruction field")
        require(source[off:off + 4] == bytes(4), "implicit addend")
        addend = field["addend"]
        if field["kind"] == 2:
            require(field["rodata_hex"] == row["rodata_hex"], "compiled constant")
        # A tail read of the same constant has A=+10 instead of -4.
        role = row["role"].removesuffix("_tail")
        base = layout[role]
        effective = int(row.get("got_slot", row["target"]), 16)
        require(base + 4 + addend == effective, "layout and decoded operand disagree")
        symbol = (field["symbol"], base)
        require(symbols.setdefault(field["index"], symbol) == symbol, "inconsistent symbol base")
        displacement = base + addend - (START + off)
        struct.pack_into("<i", placed, off, displacement)
        result = dict(offset=off, kind=field["kind"], symbol_index=field["index"],
                      symbol_base=hex(base), displacement=displacement, target=row["target"])
        if row["role"] == "unwind_resume_plt":
            result["jump_slot"] = hex(check_plt(view, effective))
        output.append(result)
    require(not fields and len(symbols) == len(layout) == 25, "incomplete symbol coverage")
    require({b for _, b in symbols.values()} == set(layout.values()), "unreferenced base")
    require(placed == expected, "placed body mismatch")
    return bytes(placed), output


def unwind(view, obj):
    target = uc.Image(view.data, uc.TARGET_NAMES)
    compiled = dict(obj["unwind"])
    for field in ("cfa", "cie", "lsda"):
        compiled[field] = bytes.fromhex(compiled[field])
    compiled["types"] = tuple(compiled["types"])
    other = target.frame(START)
    require(not uc.differences(compiled, other), "unwind mismatch")
    fde, lsda = ur.frame_sizes(compiled)
    rec = dict(result="equal", record=ur.frame_digest(compiled), fde_bytes=fde, lsda_bytes=lsda,
               evidence=str((HERE / "records.json").relative_to(ROOT)), symbol=obj["symbol"])
    ur.validate_unwind_record(rec, START, target)
    return rec


def controls(view, source, rec, obj):
    def reject(f, *args):
        try:
            f(*args)
        except ValueError:
            return
        raise AssertionError("accepted corruption")

    # Keep the recorded binding and the compiler field independent.
    n = 0
    for i, rel in enumerate(rec["relocations"]):
        for key in ("offset", "kind", "addend", "symbol", "width"):
            fields = list(obj["fields"])
            new = rel[key] + ("_other" if key == "symbol" else 1)
            fields[i] = {**fields[i], key: new}
            reject(place, view, source, rec, {**obj, "fields": fields})
            n += 1
        for key in ("target", "role", "registered_window", "got_slot", "rodata_hex"):
            if key not in rel:
                continue
            rels = list(rec["relocations"])
            rels[i] = {**rel, key: rel[key] + "0"}
            reject(place, view, source, {**rec, "relocations": rels}, obj)
            n += 1
        if "rodata_hex" in rel:
            fields = list(obj["fields"])
            fields[i] = {**fields[i], "rodata_hex": rel["rodata_hex"][:-2]}
            reject(place, view, source, rec, {**obj, "fields": fields})
            n += 1
    for role, address in LAYOUT.items():
        reject(place, view, source, rec, obj, {**LAYOUT, role: address + 1})
        n += 1
    for name in ("cfa", "lsda", "cie"):
        corrupt = {**obj["unwind"], name: obj["unwind"][name] + "00"}
        reject(unwind, view, {**obj, "unwind": corrupt})
        n += 1
    return n


def build(rec):
    with tempfile.TemporaryDirectory() as tmp:
        path, name, body, rels, payloads = probe.compile_probe_once(Path(tmp))
        obj = read_object(path.read_bytes(), rec)
        require(name == obj["symbol"] and digest(body) == obj["body_sha256"], "probe identity")
        require(rels == [{k: f[k] for k in FIELDS} for f in obj["fields"]], "RELA readers disagree")
        require(payloads == {f["offset"]: f["rodata_hex"] for f in obj["fields"]
                             if f["kind"] == 2}, "rodata readers disagree")
        return obj


def check_helpers(registry, view, rec):
    named = {r["registered_window"]: int(r["target"], 16) for r in rec["relocations"]
             if "registered_window" in r}
    require(len(named) == 18, "named helper count")
    found = set()
    for w in registry["windows"]:
        if w["id"] not in named:
            continue
        start = named[w["id"]]
        end = start + view.fde_info(start)["size"]
        require(w["target"] == "node115" and (w["start"], w["end"]) == (start, end),
                f"helper extent {start:#x}")
        require(digest(view.read_va(start, end - start)) == w["target_body_sha256"], "helper digest")
        require(start not in found, "duplicate helper")
        found.add(start)
    require(len(found) == 18, "missing helper")


def verify(*, rebuild=False, write=False, mutations=False, registry=False):
    probe.check_source_hygiene()
    data = probe.authenticate_target(probe.resolve_target_path())
    require(digest(data) == SHA, "wrong target")
    view = probe.Node115View(data)
    raw = (SOURCE / "records.json").read_bytes()
    require(digest(raw) == ORIGINAL, "source record changed")
    rec, = bp.loads_evidence(raw)["records"]
    source = (SOURCE / "bodies.bin").read_bytes()
    info = HERE / "records.json"
    binary = HERE / "placed.bin"
    if rebuild or write:
        obj = build(rec)
        require(obj == build(rec), "two compiles disagree")
    else:
        obj = bp.loads_evidence(info.read_bytes())["object"]
    placed, rows = place(view, source, rec, obj)
    frame = unwind(view, obj)
    report = dict(target="node115", target_sha256=SHA, start=START, end=END, id=rec["id"],
                  method="audited-placed-operands", object=obj, bindings=rows,
                  unplaced_raw_equal=sum(a == b for a, b in zip(source, placed)),
                  placed_sha256=digest(placed), unwind=frame)
    if write:
        info.write_bytes(encoded(report))
        binary.write_bytes(placed)
    require(encoded(report) == info.read_bytes() and placed == binary.read_bytes(), "replay mismatch")
    if registry:
        check_helpers(bp.load_registry(ROOT), view, rec)
    if mutations:
        report["rejected"] = controls(view, source, rec, obj)
    return report


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--rebuild", action="store_true")
    parser.add_argument("--write", action="store_true", help="rebuild twice and regenerate the two payloads")
    parser.add_argument("--controls", action="store_true")
    parser.add_argument("--registry", action="store_true")
    args = parser.parse_args()
    res = verify(rebuild=args.rebuild, write=args.write, mutations=args.controls, registry=args.registry)
    print("node115", SHA, "static only")
    print("create_perp_dex 0x4469de0..0x446a859, 495 instructions")
    print("unplaced", res["unplaced_raw_equal"], "fixed 2533/2533, placed 2681/2681", res["placed_sha256"])
    print("37 relocations, 25 ELF symbols, 5 read-only data operands, _Unwind_Resume JUMP_SLOT")
    print("compiled unwind", res["unwind"]["record"], res["unwind"]["result"])
    if args.rebuild or args.write:
        print("two rustc builds, symbol, extent, original bytes, RELAs, constants and unwind identical")
    if args.registry:
        print("18 named helper windows checked against node115")
    if args.controls:
        print("rejected", res["rejected"], "corruptions")
