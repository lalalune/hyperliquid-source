"""Validate the unplaced Rust object and resolve all its observed call operands."""
import io
import struct

import capstone
from elftools.elf.elffile import ELFFile

from build import HERE, check, sha, uw
from differential import LENGTH, START
from compare import ROOT, bp, copies, displacement, frame_dict, rejection

SHARD = ROOT/"research/byte-windows/action-dispatch-ad23-liquidate-plan.json"
# Field offsets in the #115 body, kind, operand VA, expected callee and
# the independently compiled Rust symbol's semantic name fragment.
OPERANDS = (
    ((0x48,), 9, 0x64dfb50, "memcmp", "memcmp"),
    ((0xfc,), 4, 0x45537a0, 0x45537a0, "16binary_search_by17h"),
    ((0x133,), 9, 0x64df480, 0x6355830, "_rjem_malloc"),
    ((0x24b, 0x56e, 0x5f6), 4, 0x393d480, 0x393d480, "map..IntoIter"),
    ((0x2b1,), 4, 0x3904b80, 0x3904b80, "10dying_next17h"),
    ((0x3d3,), 9, 0x64e4d18, 0x43bc600, "8grow_one17h"),
    ((0x477, 0x4d7, 0x527, 0x6e7), 4, 0x390d330, 0x390d330, "10dying_next17h"),
    ((0x4a2,), 4, 0x3cdc920, 0x3cdc920, "6upsert17h"),
    ((0x543, 0x59f, 0x5cb), 4, 0x458d0e0, 0x458d0e0, "vec_deque..VecDeque"),
    ((0x562, 0x5b8, 0x5ea, 0x66e, 0x698), 9, 0x64df4a0, 0x635de30, "_rjem_sdallocx"),
    ((0x578, 0x706), 4, 0x3ddd7f0, 0x3ddd7f0, "resolver..Prepared"),
    ((0x64a,), 9, 0x64df490, 0x141e251, "18handle_alloc_error"),
    ((0x676, 0x72e), 4, 0x63f0a50, "_Unwind_Resume", "_Unwind_Resume"),
    ((0x6af,), 4, 0x392e0b0, 0x392e0b0, "map..BTreeMap"),
    ((0x6fc,), 4, 0x3ddcac0, 0x3ddcac0, "resolver..OwnedRows"),
    ((0x70e, 0x734, 0x73a), 9, 0x64df4c0, 0x1680cab, "16panic_in_cleanup"),
    ((0x71e,), 4, 0x3dddce0, 0x3dddce0, "resolver..Map$LT$u64"),
    ((0x726,), 4, 0x3ddc9f0, 0x3ddc9f0, "resolver..Map$LT$$u5b$u8"),
)
FIELDS = {o: (k, va, dest, pattern)
          for offsets, k, va, dest, pattern in OPERANDS for o in offsets}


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


def decode(raw):
    decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    decoder.detail = True
    starts = set()
    fields = {}
    calls = []
    for insn in decoder.disasm(raw, START):
        off = insn.address-START
        starts.add(off)
        if insn.mnemonic == "call":
            calls.append(off)
            if insn.imm_size:
                check(insn.imm_size == 4, "near call")
                fields[off+insn.imm_offset] = 4
            elif not insn.disp_size:
                check((off, insn.op_str) == (0xa1, "r13"), "indirect memcmp")
        if "[rip " in insn.op_str:
            check((insn.mnemonic == "call" or (off == 0x45 and insn.op_str.startswith("r13,")))
                  and insn.disp_size == 4, "RIP operand")
            fields[off+insn.disp_offset] = 9
    check(insn.address+insn.size == START+LENGTH and len(calls) == 33, "full decoder extent")
    check(fields == {off: row[0] for off, row in FIELDS.items()}, "instruction field map")
    return starts


def check_placed(raw, node):
    check(len(raw) == len(node), "extent")
    for off, (_, va, _, _) in FIELDS.items():
        check(displacement(raw, START, off) == va, "operand")
    check(raw == node, "fixed")


def controls(node, frame):
    counts = {"fixed": 0, "operand": 0}
    check(rejection(check_placed, node[:-1], node) == "extent", "truncation control")
    for i in range(LENGTH):
        for bit in range(8):
            corrupt = bytearray(node)
            corrupt[i] ^= 1 << bit
            counts[rejection(check_placed, corrupt, node)] += 1
    check(counts == {"fixed": 13776, "operand": 1056}, "bit controls")
    wrong = bytearray(node)
    struct.pack_into("<i", wrong, 0x477, 0x3904b80-(START+0x477+4))
    check(rejection(check_placed, wrong, node) == "operand", "swapped dying_next helper")
    changes = {}
    for key in ("cie", "cfa", "lsda"):
        data = bytearray(frame[key])
        data[len(data)//2] ^= 1
        changed = dict(frame, **{key: bytes(data)})
        check(uw.cause(changed, frame) != "equal", "frame control")
        changes[key] = uw.cause(changed, frame)
    return dict(single_bits=counts, frame_changes=changes, truncated=True,
                wrong_dying_next_sha256=sha(wrong))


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


def proof(image, memory, fn, found, hit):
    raw, node = fn.code(), image.body(START, LENGTH)
    check(len(raw) == LENGTH and image.fdes[START]["end"] == START+LENGTH, "body extent")
    starts = decode(node)
    check(hit <= starts and len(hit) >= 200, "interpreter coverage")
    frame = image.frame(START)
    check(uw.cause(fn.frame(), frame) == "equal" and len(frame["sites"]) == 22, "unwind")
    scan = copies(image, fn)
    check(scan["fixed_byte_copies"] == [START], "legal copies")
    fields = fn.fields()
    check(len(fields) == 33 and fields.keys() == FIELDS.keys(), "field count")
    helpers = {}
    rows = []
    locations = {}
    # Calculate the normal PC-relative values from the compiler relocation,
    # assigned address and independent operand census. No node bytes are inputs.
    placed = bytearray(raw)
    for off, (kind, va, dest, symbol) in sorted(FIELDS.items()):
        k, actual, addend = fields[off]
        check(k == kind and addend == -4 and symbol in actual and
              raw[off:off+4] == bytes(4), "compiler operand")
        check(locations.setdefault(actual, va) == va and displacement(node, START, off) == va,
              "operand destination")
        if kind == 9 and isinstance(dest, int):
            check(memory.relative().get(va) == dest, "RELATIVE slot")
        if isinstance(dest, int) and hex(dest) not in helpers:
            helpers[hex(dest)] = helper(image, memory, dest, found.get(actual))
        rows.append(dict(offset=off, width=4, kind=k, addend=addend, symbol=actual,
                         operand_va=va, callee=dest))
        struct.pack_into("<i", placed, off, va+addend-(START+off))
    check(len(locations) == len(OPERANDS), "symbol aliases")
    check_placed(placed, node)
    comparison = bp.compare(raw, node, rows)
    check(comparison["relocation_qualified"] and comparison["raw_equal_bytes"] == 1736
          and comparison["equal_non_relocation_bytes"] == 1722, "fixed bytes")
    record = dict(start=START, end=START+LENGTH, source_offset=0, source_body_sha256=sha(raw),
                  relocations=rows, comparison=comparison, unwind="equal", target_hex=node.hex(),
                  target_body_sha256=sha(node), placed_sha256=sha(placed),
                  target_frame=frame_dict(frame), helpers=helpers, legal_copies=scan,
                  instructions=len(starts), executed=len(hit), missed_offsets=sorted(starts-hit),
                  controls=controls(node, frame), unwind_resume=plt(image))
    print(f"{START:#x}..{START+LENGTH:#x} {len(hit)}/{len(starts)} instruction starts visited")
    print("1736/1854 raw, 1722/1722 fixed, 33 relocation operands, CIE, CFA and 22 LSDA spans agree")
    print("rejected all 14832 single-bit changes, truncation, swapped symbol and 3 frame changes")
    return record


def shard(record):
    packet = str(HERE.relative_to(ROOT))
    evidence = f"{packet}/records.json"
    window = dict(id="node115-i3924-ad23-liquidate-plan-3ddbe40", component="action-dispatch",
                  target="node115", label="Liquidate arm 10 plan transposition (0x3ddbe40)",
                  start=START, end=START+LENGTH, target_body_sha256=record["target_body_sha256"],
                  source=dict(path=f"{packet}/rebuilt.hex", encoding="hex", offset=0, length=LENGTH,
                              body_sha256=record["source_body_sha256"]),
                  source_kind="Rust 1.95.0 unplaced compiler object with ThinLTO",
                  boundary_basis="Complete #115 FDE, three GOT callers, STT_FUNC, CIE, CFA and LSDA",
                  evidence=evidence, relocations=dict(path=evidence, pointer=["records", 0, "relocations"]))
    return dict(schema_version=1, windows=[window])
