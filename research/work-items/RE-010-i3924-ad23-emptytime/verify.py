#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""RE-010 #3924. Compare the private Linux #115 empty-context preflight."""
import argparse
import json
import platform
import re
import struct

import capstone as cs

from build import HERE, ROOT, build, dependencies, provenance, sha
import unwind_compare_115 as u
from byte_progress import compare, load_registry
from unwind_compare_115 import require

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
BEGIN, END = 0x3BECDA0, 0x3BED895
SLOT = 0x64E7E98
CALLERS = [(0x2C69220, 0x2C69416), (0x55F4760, 0x55F495C), (0x55F4D60, 0x55F4F56)]
SHARD = "research/byte-windows/action-dispatch-ad23-emptytime.json"
REL = HERE.relative_to(ROOT).as_posix()
FALLBACK = struct.pack("<d", 0.4)
MAX_CLOCK = bytes.fromhex("ded6ff7f 7f510100 ffc99a3b")
DATA = {0x459098: FALLBACK, 0x4679D0: MAX_CLOCK}
GOT = {
    0x64E0F70: 0x15ED960, 0x64E0F78: 0x162A9A0, 0x64E0AA0: 0x16290D0,
    0x64DF4A0: 0x635DE30, 0x64E6028: 0x43BBF70,
    0x64DF508: "memcpy", 0x64DF4C0: 0x1680CAB,
}
# (Instruction offset, role, compiler spelling fragment, ELF kind, symbol
#  address or GOT slot, addend). The date LEAs share one symbol base.
ROLES = [
    (0x0ac, "history insertion", "9preflight5touch", 4, 0x3ce3ee0, -4),
    (0x0fc, "delay selector", "9preflight5delay", 4, 0x36c3030, -4),
    (0x1c3, "discard delay error", "preflight..Error$u20$as", 4, 0x3d08df0, -4),
    (0x1c8, "fallback seconds", ".LCPI", 2, 0x459098, -4),
    (0x27c, "original key entry", "9preflight9user_slot", 4, 0x3cd0030, -4),
    (0x284, "count or_default", "10or_default", 4, 0x3f188f0, -4),
    (0x2a7, "seconds conversion", "21duration_from_seconds", 9, 0x64e0f70, -4),
    (0x2fd, "time of day", "22overflowing_add_signed", 9, 0x64e0f78, -4),
    (0x379, "calendar carry", "NaiveDate8add_days", 9, 0x64e0aa0, -4),
    (0x3f5, "maximum date", "anon.", 2, 0x4679d0, -4),
    (0x3fc, "maximum nanoseconds", "anon.", 2, 0x4679d0, 4),
    (0x403, "maximum seconds", "anon.", 2, 0x4679d0, 0),
    (0x59c, "collect compact rows", "SpecFromIter", 4, 0x3dd2450, -4),
    (0x632, "tree iterator disposal", "btree..map..IntoIter", 4, 0x393dc20, -4),
    (0x66f, "ring binary search", "16binary_search_by", 4, 0x4552940, -4),
    (0x6c8, "collect tree rows", "btree..map..BTreeMap", 4, 0x3889ab0, -4),
    (0x778, "ring disposal", "vec_deque..VecDeque", 4, 0x458dcb0, -4),
    (0x793, "ring deallocation", "_rjem_sdallocx", 9, 0x64df4a0, -4),
    (0x7e0, "tree iterator disposal", "btree..map..IntoIter", 4, 0x393dc20, -4),
    (0x92d, "bucket or_default", "10or_default", 4, 0x3f17b50, -4),
    (0x945, "action clone", "9preflight9duplicate", 4, 0x3d17fc0, -4),
    (0x9e1, "row vector growth", "8grow_one", 9, 0x64e6028, -4),
    (0x9ff, "move pending row", "memcpy", 9, 0x64df508, -4),
    (0xa91, "unwind deallocation", "_rjem_sdallocx", 9, 0x64df4a0, -4),
    (0xab5, "resume", "_Unwind_Resume", 4, 0x63f0a50, -4),
    (0xac5, "release action", "release_preflight_action", 4, 0x3d0ac90, -4),
    (0xacc, "panic during cleanup", "16panic_in_cleanup", 9, 0x64df4c0, -4),
    (0xaf0, "resume", "_Unwind_Resume", 4, 0x63f0a50, -4),
]
DEC = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
DEC.detail = True


def freeze(data):
    return json.loads(json.dumps(data, default=bytes.hex, sort_keys=True))


def material(node, section, address, length):
    off = node._offset(section, address)
    require(node._offset(section, address + length - 1) == off + length - 1, section)
    return node.data[off:off+length]


def imports(node, section, slot, kind, name):
    symbols = list(node._symtab(".dynsym", ".dynstr"))
    s = node.secs[section]
    data = node.data[s["offset"]:s["offset"]+s["size"]]
    hits = [(i & 0xffffffff, symbols[i >> 32][0], add)
            for addr, i, add in struct.iter_unpack("<QQq", data) if addr == slot]
    require(hits == [(kind, name, 0)], name)


def image():
    require(u.SHA256 == SHA and u.TARGET == "artifacts/node/115/hl-node", "target pin")
    node = u.load_target()
    require(node.fdes[BEGIN]["end"] == END and node.frame(BEGIN)["range"] == END-BEGIN, "target FDE")
    require([p for p, name in node.slots.items() if name == hex(BEGIN)] == [SLOT], "preflight slot")
    require(node.frame(BEGIN)["personality"] == "rust_eh_personality", "node personality")
    for slot, dest in GOT.items():
        if isinstance(dest, int):
            require(node.slots.get(slot) == hex(dest) and dest in node.fdes, f"slot {slot:#x}")
    imports(node, ".rela.dyn", 0x64df508, 6, "memcpy")
    imports(node, ".rela.plt", 0x64ee178, 7, "_Unwind_Resume")
    stub = material(node, ".plt", 0x63f0a50, 6)
    require(stub[:2] == b"\xff\x25" and 0x63f0a56 + struct.unpack_from("<i", stub, 2)[0] == 0x64ee178,
            "resume PLT")
    for base, value in DATA.items():
        require(material(node, ".rodata", base, len(value)) == value, "target constant")
    return node


def callers(node):
    rows = []
    for start, site in CALLERS:
        size = node.frame(start)["range"]
        ops = list(DEC.disasm(node.body(start, size), start))
        require(sum(i.size for i in ops) == size, "caller decode")
        calls = [i for i in ops if i.bytes[:2] == b"\xff\x15" and i.address+i.size+i.disp == SLOT]
        require([i.address for i in calls] == [site], "incoming call")
        rows.append(dict(start=hex(start), end=hex(start+size), site=hex(site), raw=calls[0].bytes.hex(),
                         slot=hex(SLOT), target=hex(BEGIN)))
    return rows


def decoded(body):
    ops = list(DEC.disasm(body, BEGIN))
    require(len(ops) == 557 and sum(i.size for i in ops) == END-BEGIN == len(body), "whole-body decode")
    starts = {i.address for i in ops}
    for op in ops:
        if op.group(cs.CS_GRP_JUMP):
            require(op.operands[0].type == cs.CS_OP_IMM and op.operands[0].imm in starts,
                    "internal branch destination")
    operands = [i for i in ops if i.mnemonic == "call" or "rip" in i.op_str]
    require([op.address-BEGIN for op in operands] == [row[0] for row in ROLES], "all operand sites")
    return operands


def constant_check(fallback, maximum):
    require(fallback == FALLBACK and maximum == MAX_CLOCK, "compiled literals")


def check_frame(actual, expected):
    require(not u.differences(actual, expected) and actual["sites"] == expected["sites"]
            and actual["filters"] == expected["filters"], "CIE/CFA/LSDA")


def placement(source, refs):
    require(len(source) == END-BEGIN and len(refs) == len(ROLES), "placement extent")
    placed = bytearray(source)
    for ref, (pc, _, fragment, kind, base, add) in zip(refs, ROLES, strict=True):
        width = 1 if kind == 4 else 2 if kind == 9 else 4 if pc == 0x1c8 else 3
        offset = pc + width
        require((ref["offset"], ref["kind"], ref["width"], ref["addend"]) == (offset, kind, 4, add)
                and fragment in ref["symbol"], "compiler role")
        require(source[offset:offset+4] == bytes(4), "nonzero compiler field")
        struct.pack_into("<i", placed, offset, base + add - (BEGIN + offset))
    return bytes(placed)


def validate(source, target, refs):
    require(placement(source, refs) == target, "placed comparison")


def check_operands(node, source, target, record):
    refs = record["relocations"]
    require(record["size"] == END-BEGIN and re.fullmatch("_ZN9preflight9preflight17h[0-9a-f]{16}E",
                                                        record["symbol"]) is not None, "Rust symbol")
    validate(source, target, refs)
    check_frame(record["frame"], freeze(node.frame(BEGIN)))
    symbols = [row["symbol"] for row in refs]
    defs = record["definitions"]
    require(symbols[9] == symbols[10] == symbols[11] and symbols[13] == symbols[18], "shared targets")
    require(defs[symbols[5]]["size"] == 275 and defs[symbols[19]]["size"] == 331, "entry roles")
    constant_check(bytes.fromhex(record["fallback"]), bytes.fromhex(defs[symbols[9]]["data"]))
    table = []
    for row, native, compiled, role in zip(refs, decoded(target), decoded(source), ROLES, strict=True):
        pc, label, _, kind, base, add = role
        for inst in (native, compiled):
            if kind == 4:
                require(inst.bytes[0] == 0xe8 and inst.imm_size == 4, "PLT32")
                field = inst.imm_offset
            else:
                require(inst.disp_size == 4 and "rip" in inst.op_str, "RIP-relative")
                require((inst.mnemonic == "call") == (kind == 9), "GOT vs constant")
                field = inst.disp_offset
            require(field+pc == row["offset"] and field+4 == inst.size, "instruction field")
        dest = native.operands[0].imm if kind == 4 else native.address+native.size+native.disp
        require(dest == base+add+4, "native destination")
        effective = GOT.get(base, base)
        item = dict(instruction_offset=pc, role=label, destination=hex(dest), raw=native.bytes.hex())
        if kind == 9:
            item["got_target"] = hex(effective) if isinstance(effective, int) else effective
        if isinstance(effective, int) and kind != 2 and effective != 0x63f0a50:
            item["native_callee_bytes"] = node.fdes[effective]["end"] - effective
        table.append(item)
    return table


def rejected(check, *args):
    try:
        check(*args)
    except ValueError:
        return
    raise ValueError(f"corruption accepted by {check.__name__}")


def flip(data, at):
    return data[:at] + bytes([data[at] ^ 1]) + data[at+1:]


def controls(source, target, refs, frame):
    # Exercise the comparison itself, independently of the whole-ELF hash.
    for i in range(len(source)):
        rejected(validate, flip(source, i), target, refs)
        rejected(validate, source, flip(target, i), refs)
    for changed in (source[:-1], source+b"\0"):
        rejected(validate, changed, target, refs)
    for changed in (target[:-1], target+b"\0"):
        rejected(validate, source, changed, refs)
    damages = {"offset": -1, "kind": 99, "width": 8, "addend": 8, "symbol": "wrong_role"}
    for i in range(len(refs)):
        for key, value in damages.items():
            corrupt = refs.copy()
            corrupt[i] = dict(refs[i], **{key: value})
            rejected(validate, source, target, corrupt)
    for i in range(len(FALLBACK)):
        rejected(constant_check, flip(FALLBACK, i), MAX_CLOCK)
    for i in range(len(MAX_CLOCK)):
        rejected(constant_check, FALLBACK, flip(MAX_CLOCK, i))
    changed_bytes = {}
    for field in ("cie", "cfa", "lsda"):
        raw = bytes.fromhex(frame[field])
        for i in range(len(raw)):
            rejected(check_frame, dict(frame, **{field: flip(raw, i).hex()}), frame)
        changed_bytes[field] = len(raw)
    for field in ("personality", "types", "sites", "filters", "range"):
        rejected(check_frame, dict(frame, **{field: None}), frame)
    return dict(target_bit_flips=len(target), object_bit_flips=len(source), extent_changes=4,
                changed_relocation_attributes=len(refs)*len(damages), constant_bytes=20,
                frame_byte_flips=changed_bytes, other_frame_fields=5)


def trials(source, target, compiler, inline_key, fallback):
    refs = compiler["relocations"]
    key_result = compare(inline_key, target, refs)
    changed = key_result["non_relocation_difference_offsets"]
    require(len(changed) == 10 and all(0x7c <= i < 0x89 for i in changed), "key scheduling control")
    rejected(validate, inline_key, target, refs)
    require(fallback == struct.pack("<d", 0.5), "fallback trial")
    rejected(constant_check, fallback, MAX_CLOCK)
    return dict(
        inline_key=dict(raw=inline_key.hex(), comparison=key_result, same_frame_and_relocations=True),
        different_fallback=dict(same_text_as=sha(source), identical_frame_and_relocations=True,
                                data=fallback.hex(), expected=FALLBACK.hex(), qualified=False))


def packet(node, source, compiler, inline_key, fallback):
    target = node.body(BEGIN, END-BEGIN)
    table = check_operands(node, source, target, compiler)
    result = compare(source, target, compiler["relocations"])
    require(result["relocation_qualified"] and result["non_relocation_bytes"] == 2693
            and result["raw_equal_bytes"] == 2703, "coverage")
    return freeze(dict(
        task="RE-010 #3924", baseline="7f21f18d2f99514a8d8d5c84635931ecb883bada",
        target=u.TARGET, sha256=SHA, start=BEGIN, end=END, file_offset=node._offset(".text", BEGIN),
        instructions=557, incoming=callers(node), provenance=provenance(), compiler=compiler,
        target_frame=node.frame(BEGIN), target_body_sha256=sha(target), source_body_sha256=sha(source),
        target_constants={hex(base): blob.hex() for base, blob in DATA.items()},
        operands=table, comparison=result, placed_sha256=sha(placement(source, compiler["relocations"])),
        controls=controls(source, target, compiler["relocations"], compiler["frame"]),
        negative=trials(source, target, compiler, inline_key, fallback)))


def rebuild():
    dependencies()
    source, record = build(tests=True)
    require(build() == (source, record), "two release builds disagree")
    inline_key, other = build("inline_key")
    require(other == record, "inline key changed more than text")
    altered, other = build("different_fallback")
    require(altered == source and other == dict(record, fallback=other["fallback"]), "fallback changed code")
    return source, freeze(record), inline_key, bytes.fromhex(other["fallback"])


def shard(record):
    evidence = REL + "/records.json"
    return dict(schema_version=1, windows=[dict(
        id="node115-i3924-preflight-3becda0",
        label="Action dispatch empty-context timing and queue preflight at 0x3becda0",
        component="action-dispatch", target="node115", start=BEGIN, end=END,
        source_kind="first-party rebuild", evidence=evidence,
        boundary_basis="Full #115 FDE and Rust 1.95.0 ThinLTO STT_FUNC, equal CIE, CFA and LSDA",
        source=dict(path=REL + "/rebuilt.hex", encoding="hex", offset=0, length=END-BEGIN,
                    body_sha256=record["source_body_sha256"]),
        target_body_sha256=record["target_body_sha256"],
        relocations=dict(path=evidence, pointer=["compiler", "relocations"]))])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--rebuild", action="store_true", help="compile and verify the saved records")
    mode.add_argument("--write", action="store_true", help="rebuild and refresh the packet captures")
    parser.add_argument("--shard", choices=(SHARD, "work/emptytime/shard.json"), default=SHARD)
    args = parser.parse_args()
    print("Python", platform.python_version(), "Capstone", cs.__version__)
    node = image()
    print("Linux #115", SHA, "target", hex(BEGIN), hex(END))
    raw_file, log = HERE / "rebuilt.hex", HERE / "records.json"
    if args.rebuild or args.write:
        data = rebuild()
        print("Two compiler objects agree. Inert tests and two negative builds passed.")
    else:
        saved = json.loads(log.read_bytes())
        neg = saved["negative"]
        data = (bytes.fromhex(raw_file.read_text()), saved["compiler"],
                bytes.fromhex(neg["inline_key"]["raw"]), bytes.fromhex(neg["different_fallback"]["data"]))
    fresh = packet(node, *data)
    if args.write:
        raw_file.write_text(data[0].hex() + "\n")
        log.write_text(json.dumps(fresh, indent=2, sort_keys=True) + "\n")
        (ROOT / args.shard).write_text(json.dumps(shard(fresh), indent=2, sort_keys=True) + "\n")
    require(bytes.fromhex(raw_file.read_text()) == data[0] and json.loads(log.read_bytes()) == fresh,
            "frozen comparison differs")
    require(load_registry(ROOT, args.shard) == shard(fresh), "registration")
    print("3 incoming calls through", hex(SLOT), "557 instructions, 28 verified compiler operands")
    print("Raw 2703/2805. Fixed 2693/2693. Placed 2805/2805. CIE, CFA and LSDA agree.")
    print("Rejected the reordered key materialization and the 0.5 pool with identical text.")
    print("Corruption rejections", fresh["controls"])


if __name__ == "__main__":
    main()
