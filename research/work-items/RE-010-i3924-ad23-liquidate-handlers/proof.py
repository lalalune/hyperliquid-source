"""Verify every compiler operand, location, FDE and unwind record independently."""
import io
import struct

import capstone
from elftools.elf.elffile import ELFFile

from build import HERE, ROOT, check, sha, uw
from compare import bp, copies, displacement, frame_dict, rejection
from operands import ERROR, GOT, LOCATION, ROUTES, SIZES, UNWIND, VTABLE, table

SHARD = ROOT / "research/byte-windows/action-dispatch-ad23-liquidate-handlers.json"


def plt(image):
    elf = ELFFile(io.BytesIO(image.data))
    table = elf.get_section_by_name(".dynsym")
    section = elf.get_section_by_name(".plt")
    at = 0x63f0a50
    start = section["sh_addr"]
    raw = section.data()[at-start:at-start+16]
    check(start <= at and len(raw) == 16 and raw[:2] == b"\xff\x25", "PLT instruction")
    slot = displacement(raw, at, 2)
    items = elf.get_section_by_name(".rela.plt").iter_relocations()
    r, = [r for r in items if r["r_offset"] == slot]
    sym = table.get_symbol(r["r_info_sym"]).name
    check((slot, r["r_info_type"], r["r_addend"], sym) ==
          (0x64ee178, 7, 0, "_Unwind_Resume"), "PLT JUMP_SLOT")
    return dict(start=at, raw=raw.hex(), slot=slot, symbol=sym)


def helper(image, memory, dest, fn):
    a, b = memory.exact_fde(dest)
    check(a == dest and image.fdes[a]["end"] == b, "callee FDE")
    target = image.body(a, b-a)
    result = dict(start=a, end=b, length=b-a, target_sha256=sha(target))
    if fn:
        result.update(compiler=fn.record(), unwind=uw.cause(fn.frame(), image.frame(a)))
        if len(fn.code()) == b-a:
            result["comparison"] = bp.compare(fn.code(), target, fn.record()["fields"])
    return result


def decode(start, raw, sites):
    decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    decoder.detail = True
    starts = set()
    fields = {}
    for insn in decoder.disasm(raw, start):
        off = insn.address - start
        starts.add(off)
        if insn.mnemonic == "call":
            if insn.imm_size:
                check(insn.imm_size == 4 and insn.bytes[0] == 0xe8, "near call")
                fields[off+insn.imm_offset] = 4
            else:
                check(insn.bytes[:2] == bytes.fromhex("ff15") and insn.disp_size == 4, "GOT call")
                fields[off+insn.disp_offset] = 9
        elif "[rip " in insn.op_str:
            check(insn.mnemonic == "lea" and insn.disp_size == 4, "data operand")
            fields[off+insn.disp_offset] = 2
    check(insn.address+insn.size == start+len(raw), "decoder extent")
    check(fields == {o: r[0] for o, r in sites.items()}, "field census")
    return starts


def leaf(memory, addr, data, destructor):
    raw = bytes.fromhex(data["data_hex"])
    fields = data["fields"]
    pos = memory.offset(addr)
    check(memory.blob[pos:pos+len(raw)] == raw, "data content")
    if addr == 0x7d3212:
        check(not fields and len(raw) == 43, "result panic message")
        return
    if addr == 0x648c5f8:
        check(set(fields) == {"0", "24"} and fields["0"] == destructor and
              "resolver..Error$u20$as$u20$core..fmt..Debug" in fields["24"], "vtable roles")
        check(struct.unpack("<4Q", raw) == (0, 112, 16, 0), "vtable layout")
        for slot, target in VTABLE.items():
            check(memory.relative().get(slot) == target, "vtable RELATIVE")
            memory.exact_fde(target)
        return
    location, line, column = LOCATION[addr]
    path = fields["0"].encode()
    check(set(fields) == {"0"} and memory.relative().get(addr) == location, "Location reference")
    check(struct.unpack("<QQII", raw) == (0, len(path), line, column), "Location content")
    at = memory.offset(location)
    check(memory.blob[at:at+len(path)] == path, "Location path")


def check_placed(start, sites, raw, node):
    check(len(raw) == len(node), "extent")
    for off, (_, va, _) in sites.items():
        check(displacement(raw, start, off) == va, "operand")
    check(raw == node, "fixed")


def controls(start, sites, node, frame):
    def classify(blob):
        return rejection(check_placed, start, sites, blob, node)

    counts = {"fixed": 0, "operand": 0}
    check(classify(node[:-1]) == "extent", "truncation control")
    for i in range(len(node)):
        for bit in range(8):
            corrupt = bytearray(node)
            corrupt[i] ^= 1 << bit
            counts[classify(corrupt)] += 1
    check(counts["operand"] == len(sites)*32, "bit controls")
    # A real call to the other lookup or an alternate data address should be
    # rejected even if all bytes outside the RELA fields remain unchanged.
    swapped = {}
    for kind in (2, 4, 9):
        off, dest = next((o, va) for o, (k, va, _) in sites.items() if k == kind)
        second = next(va for k, va, _ in sites.values() if k == kind and va != dest)
        wrong = bytearray(node)
        struct.pack_into("<i", wrong, off, second-(start+off+4))
        check(classify(wrong) == "operand", "swapped operand")
        swapped[kind] = dict(offset=off, operand=dest, changed=second, sha256=sha(wrong))
    changes = {}
    for key in ("cie", "cfa", "lsda"):
        data = bytearray(frame[key])
        data[len(data)//2] ^= 1
        changed = dict(frame, **{key: bytes(data)})
        check(uw.cause(changed, frame) != "equal", "frame control")
        changes[key] = uw.cause(changed, frame)
    return dict(single_bits=counts, frame_changes=changes, truncated=True, swapped=swapped)


def proof(route, image, memory, fn, found, report, hit):
    start, length, sites = ROUTES[route][0], SIZES[route], table(route)
    raw, node = fn.code(), image.body(start, length)
    check(len(raw) == length and image.fdes[start]["end"] == start+length, "handler extent")
    starts = decode(start, node, sites)
    check(len(starts) == (868 if route == "central" else 840), "instruction count")
    check(hit <= starts and len(hit) >= 450, "interpreter coverage")
    frame = image.frame(start)
    check(uw.cause(fn.frame(), frame) == "equal" and
          len(frame["sites"]) == (21 if route == "central" else 24), "unwind")
    scan = copies(image, fn)
    check(scan["fixed_byte_copies"] == [start], "legal copies")
    fields = fn.fields()
    check(fields.keys() == sites.keys(), "compiler field set")
    check(set(report["data"]) == {hex(o) for o, row in sites.items() if row[0] == 2}, "data set")
    destructor, = {s for k, s, a in fields.values() if ERROR in s}
    helpers = {}
    rows = []
    locations = {}
    placed = bytearray(raw)
    for off, (kind, va, pattern) in sites.items():
        k, actual, addend = fields[off]
        check(k == kind and addend == -4 and pattern in actual and
              raw[off:off+4] == bytes(4), f"compiler operand {off:#x}")
        check(locations.setdefault(actual, va) == va and displacement(node, start, off) == va,
              "operand destination")
        row = dict(offset=off, width=4, kind=k, addend=addend, symbol=actual, operand_va=va)
        if kind == 2:
            leaf(memory, va, report["data"][hex(off)], destructor)
        else:
            dest = GOT[va] if kind == 9 else UNWIND if va == 0x63f0a50 else va
            if kind == 9 and isinstance(dest, int):
                check(memory.relative().get(va) == dest, "GOT RELATIVE")
            if isinstance(dest, int) and hex(dest) not in helpers:
                if kind == 4:
                    check(actual in found, "missing local call definition")
                helpers[hex(dest)] = helper(image, memory, dest, found.get(actual))
            row["callee"] = dest
        rows.append(row)
        struct.pack_into("<i", placed, off, va+addend-(start+off))
    check_placed(start, sites, placed, node)
    comparison = bp.compare(raw, node, rows)
    check(comparison["relocation_qualified"] and
          comparison["equal_non_relocation_bytes"] == length-184, "fixed bytes")
    tests = controls(start, sites, node, frame)
    print(route, hex(start), len(hit), "of", len(starts), "instruction starts visited")
    print(comparison["raw_equal_bytes"], "raw of", length, "bytes,", length-184,
          "fixed,", len(rows), "checked operands,", len(frame["sites"]), "LSDA spans, equal unwind")
    print("rejected", length*8, "single-bit changes, truncation, 3 swapped fields and 3 frame changes")
    return dict(route=route, start=start, end=start+length, source_offset=0,
                source_body_sha256=sha(raw),
                relocations=rows, comparison=comparison, unwind="equal", target_hex=node.hex(),
                target_body_sha256=sha(node), placed_sha256=sha(placed),
                target_frame=frame_dict(frame), helpers=helpers, legal_copies=scan,
                instructions=len(starts), executed=len(hit), missed_offsets=sorted(starts-hit),
                controls=tests)


def shard(records):
    packet = str(HERE.relative_to(ROOT))
    evidence = f"{packet}/records.json"
    windows = []
    for i, record in enumerate(records):
        route, start, end = record["route"], record["start"], record["end"]
        windows.append(dict(
            id=f"node115-i3924-ad23-liquidate-handler-{start:x}", component="action-dispatch",
            target="node115", label=f"Liquidate arm 10 {route} handler ({start:#x})",
            start=start, end=end, target_body_sha256=record["target_body_sha256"],
            source=dict(path=f"{packet}/{route}.hex", encoding="hex",
                        offset=record["source_offset"], length=end-start,
                        body_sha256=record["source_body_sha256"]),
            source_kind="Rust 1.95.0 unplaced compiler object with ThinLTO",
            boundary_basis="Complete #115 FDE, wrapper and router callers, STT_FUNC, CIE, CFA and LSDA",
            evidence=evidence, relocations=dict(path=evidence, pointer=["records", i, "relocations"])))
    return dict(schema_version=1, windows=windows)
