#!/usr/bin/env python3
"""Verify the RE-011 account undo-arm packet against node #115.

Static checks on the pinned ELF (parsed and decoded with Capstone, never
run): target digest, FDE extents, the twelve jump-table entries of the undo
dispatcher 0x5be3400, the instruction facts of its account arms, the panic
Locations of every account lookup, the relocations of the slow drop and the
panic entry, and the keccak256("") literal. Every instruction, table and
Location fact has a corruption control: one flipped byte must break it. Then
`emulate.py` regenerates the executed vectors, which must equal the committed
file, its code-byte controls must each change them, and the instructions of
0x5be3400 executed here and by RE-011-node115-sstore-journaled-db are counted.

    python3 verify.py [--binary-only]
"""
import argparse
import hashlib
import importlib.util
import struct
import sys
from pathlib import Path

import capstone

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import x86_115 as X  # noqa: E402

FDES = {0x5BE3400: 0x5BE3B49, 0x5BE2230: 0x5BE2344}
TABLE = 0x942248
ARMS = (0x5BE3427, 0x5BE365E, 0x5BE358E, 0x5BE35DC, 0x5BE34BE, 0x5BE36BF, 0x5BE36F1, 0x5BE361D, 0x5BE3915,
        0x5BE3536, 0x5BE372B, 0x5BE3458)   # tags 0..=11
ENTRY_FILE = "/home/ubuntu/hl/code_Mainnet/z_vendor/revm-context-interface/src/journaled_state/entry.rs"
# Location record -> (line, column) of each account lookup's panic
LOCATIONS = {0x64BF6B8: (319, 41), 0x64BF6D0: (334, 55), 0x64BF6E8: (352, 57), 0x64BF718: (360, 55),
             0x64BF730: (365, 49), 0x64BF748: (367, 45), 0x64BF760: (374, 41), 0x64BF778: (377, 58),
             0x64BF790: (384, 60), 0x64BF808: (431, 51)}
RELOCATIONS = {0x64E4FA8: 0x5BDE820, 0x64DF830: 0x1680C10, 0x64E6D68: 0x5BE3400}   # slow drop, panic, revert slot
KECCAK_EMPTY = (0x4585A0, "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470")

# (address, Capstone text, RIP target or None, meaning)
INSNS = [
    (0x5BE3414, "movzx eax, byte ptr [rdi]", None, "tag byte +0x00"),
    (0x5BE3417, "lea rsi, [rip - 0x52a11d6]", 0x942248, "jump table"),
    (0x5BE341E, "movsxd rax, dword ptr [rsi + rax*4]", None, "relative entry"),
    (0x5BE3425, "jmp rax", None, "arm"),
    (0x5BE342E, "movdqu xmm0, xmmword ptr [rdi + 1]", None, "tag 0 address +0x01"),
    (0x5BE344C, "or byte ptr [rax + 0x8c], 0x10", None, "tag 0 status |= 0x10"),
    (0x5BE347E, "movups xmm0, xmmword ptr [rip - 0x578aed5]", 0x4585B0, "tag 11 keccak256('') high half"),
    (0x5BE3485, "movups xmmword ptr [rbx + 0x58], xmm0", None, "tag 11 code hash +0x58"),
    (0x5BE3489, "movdqu xmm0, xmmword ptr [rip - 0x578aef1]", 0x4585A0, "tag 11 keccak256('') low half"),
    (0x5BE3491, "movdqu xmmword ptr [rbx + 0x48], xmm0", None, "tag 11 code hash +0x48"),
    (0x5BE3496, "add rbx, 0x70", None, "tag 11 code field"),
    (0x5BE349A, "mov rax, qword ptr [rax + 0x70]", None, "tag 11 code reference"),
    (0x5BE34A3, "lock dec qword ptr [rax]", None, "tag 11 release one reference"),
    (0x5BE34AC, "call qword ptr [rip + 0x901af6]", 0x64E4FA8, "tag 11 slow drop of the last reference"),
    (0x5BE34B2, "mov qword ptr [rbx], 0", None, "tag 11 code = none"),
    (0x5BE34C5, "movups xmm0, xmmword ptr [rdi + 1]", None, "tag 4 from +0x01"),
    (0x5BE34D5, "movdqu xmm0, xmmword ptr [rdi + 0x15]", None, "tag 4 to +0x15"),
    (0x5BE34DF, "mov r14, qword ptr [rdi + 0x30]", None, "tag 4 amount limb 0 +0x30"),
    (0x5BE34EB, "mov r13, qword ptr [rdi + 0x48]", None, "tag 4 amount limb 3 +0x48"),
    (0x5BE3505, "add qword ptr [rax + 0x28], r14", None, "tag 4 from balance += amount"),
    (0x5BE3511, "adc qword ptr [rax + 0x40], r13", None, "tag 4 carry chain, final carry dropped"),
    (0x5BE3523, "jne 0x5be39d4", None, "tag 4 to found: shared subtract"),
    (0x5BE3529, "lea rdi, [rip + 0x8dc218]", 0x64BF748, "tag 4 missing to"),
    (0x5BE3602, "movdqu xmm0, xmmword ptr [r14 + 0x18]", None, "tag 3 old balance +0x18"),
    (0x5BE360E, "movdqu xmmword ptr [rax + 0x38], xmm1", None, "tag 3 balance upper half"),
    (0x5BE3613, "movdqu xmmword ptr [rax + 0x28], xmm0", None, "tag 3 balance lower half"),
    (0x5BE362E, "movzx ebp, byte ptr [rdi + 0x15]", None, "tag 7 flag byte +0x15"),
    (0x5BE3646, "xor bpl, 0x7f", None, "tag 7 mask = byte ^ 0x7f"),
    (0x5BE364A, "and byte ptr [rax + 0x8c], bpl", None, "tag 7 status &= mask"),
    (0x5BE3651, "mov qword ptr [rax + 0x68], 0", None, "tag 7 nonce = 0"),
    (0x5BE3665, "movups xmm0, xmmword ptr [rdi + 2]", None, "tag 1 address +0x02"),
    (0x5BE3675, "movups xmm0, xmmword ptr [rdi + 0x16]", None, "tag 1 target +0x16"),
    (0x5BE367D, "movzx ebp, byte ptr [rdi + 1]", None, "tag 1 mode +0x01"),
    (0x5BE36A9, "je 0x5be397e", None, "tag 1 mode 0"),
    (0x5BE36AF, "cmp ebp, 1", None, "tag 1 mode 1"),
    (0x5BE36B2, "jne 0x5be3986", None, "tag 1 other modes keep the status"),
    (0x5BE36B8, "mov cl, 0xbf", None, "tag 1 mode 1 mask"),
    (0x5BE397E, "mov cl, 0xbd", None, "tag 1 mode 0 mask"),
    (0x5BE3980, "and byte ptr [rax + 0x8c], cl", None, "tag 1 status &= mask"),
    (0x5BE3986, "add qword ptr [rax + 0x28], r14", None, "tag 1 balance += amount"),
    (0x5BE39B9, "cmp eax, 0xffff", None, "tag 1 address == target (20 bytes)"),
    (0x5BE39BE, "je 0x5be39e4", None, "tag 1 same address: no second lookup"),
    (0x5BE39CE, "je 0x5be3adc", None, "tag 1 missing target"),
    (0x5BE39D4, "sub qword ptr [rax + 0x28], r14", None, "tags 1 and 4 second balance -= amount"),
    (0x5BE39E0, "sbb qword ptr [rax + 0x40], r13", None, "borrow chain, final borrow dropped"),
    (0x5BE36D0, "mov r14, qword ptr [rdi + 0x18]", None, "tag 5 previous nonce +0x18"),
    (0x5BE36E8, "mov qword ptr [rax + 0x68], r14", None, "tag 5 nonce = previous"),
    (0x5BE3716, "mov rcx, qword ptr [rax + 0x68]", None, "tag 6 nonce"),
    (0x5BE371A, "cmp rcx, 1", None, "tag 6 borrow when zero"),
    (0x5BE371E, "adc rcx, -1", None, "tag 6 saturating decrement"),
    (0x5BE3722, "mov qword ptr [rax + 0x68], rcx", None, "tag 6 nonce stored"),
    (0x5BE376F, "test rdx, rdx", None, "tag 10 transient context (not executed here)"),
    (0x5BE3772, "je 0x5be39e4", None, "tag 10 without context returns"),
    (0x5BE3A74, "lea rdi, [rip + 0x8dbc3d]", 0x64BF6B8, "tag 0 missing account"),
    (0x5BE3A81, "lea rdi, [rip + 0x8dbc48]", 0x64BF6D0, "tag 1 missing account"),
    (0x5BE3ADC, "lea rdi, [rip + 0x8dbc05]", 0x64BF6E8, "tag 1 missing target"),
    (0x5BE3A5A, "lea rdi, [rip + 0x8dbcb7]", 0x64BF718, "tag 3 missing account"),
    (0x5BE3A40, "lea rdi, [rip + 0x8dbce9]", 0x64BF730, "tag 4 missing from"),
    (0x5BE3A8E, "lea rdi, [rip + 0x8dbccb]", 0x64BF760, "tag 5 missing account"),
    (0x5BE3A9B, "lea rdi, [rip + 0x8dbcd6]", 0x64BF778, "tag 6 missing account"),
    (0x5BE3A67, "lea rdi, [rip + 0x8dbd22]", 0x64BF790, "tag 7 missing account"),
    (0x5BE3A33, "lea rdi, [rip + 0x8dbdce]", 0x64BF808, "tag 11 missing account"),
    (0x5BE3A7B, "call qword ptr [rip + 0x8fbdaf]", 0x64DF830, "panic entry"),
]


def require(condition, label):
    if not condition:
        raise ValueError(label)


def decode(blob, image, va):
    decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    decoder.detail = True
    o = image.offset(va)
    row = next(decoder.disasm(bytes(blob[o:o + 16]), va, 1), None)
    require(row is not None, "decode %#x" % va)
    return row


def rip_target(row):
    for op in row.operands:
        if op.type == capstone.x86.X86_OP_MEM and op.mem.base == capstone.x86.X86_REG_RIP:
            return row.address + row.size + op.mem.disp
    return None


def check_insn(blob, image, va, text, target):
    row = decode(blob, image, va)
    require("%s %s" % (row.mnemonic, row.op_str) == text, "%#x is %r" % (va, text))
    require(rip_target(row) == target, "%#x names %s" % (va, target and hex(target)))
    return row.size


def check_table(blob, image):
    o = image.offset(TABLE)
    arms = tuple(TABLE + struct.unpack_from("<i", blob, o + 4 * tag)[0] for tag in range(12))
    require(arms == ARMS, "jump table 0x942248 tags 0..=11")


def check_locations(blob, image, rel):
    for record, (line, column) in LOCATIONS.items():
        path, at_line, at_column = image.location(record, rel)
        require((path, at_line, at_column) == (ENTRY_FILE, line, column), "Location %#x" % record)
        stored = struct.unpack_from("<II", blob, image.offset(record) + 16)
        require(stored == (line, column), "Location %#x line and column bytes" % record)


def check_binary(image):
    for start, end in FDES.items():
        require(image.exact_fde(start) == (start, end), "FDE %#x..%#x" % (start, end))
    blob = image.blob
    sizes = {va: check_insn(blob, image, va, text, target) for va, text, target, _ in INSNS}
    check_table(blob, image)
    rel = image.relative()
    for slot, target in RELOCATIONS.items():
        require(rel.get(slot) == target, "relocation %#x -> %#x" % (slot, target))
    check_locations(blob, image, rel)
    va, digest = KECCAK_EMPTY
    require(bytes(blob[image.offset(va):image.offset(va) + 32]).hex() == digest, "keccak256('') at 0x4585a0")
    rejected = 0
    for va, text, target, label in INSNS:
        copy = bytearray(blob)
        copy[image.offset(va) + sizes[va] - 1] ^= 0x01
        try:
            check_insn(copy, image, va, text, target)
        except (ValueError, StopIteration):
            rejected += 1
            continue
        raise ValueError("corruption accepted: " + label)
    for tag in range(12):
        copy = bytearray(blob)
        copy[image.offset(TABLE) + 4 * tag] ^= 0x04
        try:
            check_table(copy, image)
        except ValueError:
            rejected += 1
            continue
        raise ValueError("jump-table corruption accepted for tag %d" % tag)
    for record in LOCATIONS:
        copy = bytearray(blob)
        copy[image.offset(record) + 16] ^= 0x01
        try:
            check_locations(copy, image, rel)
        except ValueError:
            rejected += 1
            continue
        raise ValueError("Location corruption accepted at %#x" % record)
    return {"fdes": len(FDES), "instructions": len(INSNS), "table_entries": 12, "relocations": len(RELOCATIONS),
            "locations": len(LOCATIONS), "corruptions_rejected": rejected}


def load(path, name):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def dispatcher_rows(image):
    decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    start, end = 0x5BE3400, FDES[0x5BE3400]
    return {r.address for r in decoder.disasm(image.blob[image.offset(start):image.offset(end)], start)}


def check_emulation(image):
    emulate = load(HERE / "emulate.py", "re11_undo_accounts_emulate")
    env = emulate.Env(image)
    emulate.B.KECCAK = env.keccak_empty
    pools = emulate.B.pools()
    lines, _ = emulate.run_cases(env, pools, emulate.COUNTS["cases"])
    texts, stats = emulate.build(image=image)
    for name, text in texts.items():
        require((emulate.TESTS / name).read_text() == text, name + " equals the regenerated emulation")
    controls = emulate.run_controls(emulate.CONTROL_COUNTS)
    # the dispatcher instructions both packets execute (arms 2, 8 and 9 run in the base packet)
    rows = dispatcher_rows(image)
    here = env.m.seen & rows
    base = emulate.B.Env(image)
    emulate.B.run_undo(base, pools, emulate.B.COUNTS["undo"])
    emulate.B.run_undo(base, pools, emulate.B.COUNTS["dense"], True, emulate.B.COUNTS["undo"])
    both = here | (base.m.seen & rows)
    stats["dispatcher_union"] = "%d/%d" % (len(both), len(rows))
    order = sorted(rows)
    spans, start = [], None
    for k, va in enumerate(order):
        missing = va not in both
        if missing and start is None:
            start = va
        if start is not None and (not missing or k == len(order) - 1):
            spans.append("%#x..%#x" % (start, va if not missing else FDES[0x5BE3400]))
            start = None
    stats["dispatcher_not_executed"] = "%d instructions: %s" % (len(rows - both), ", ".join(spans))
    return stats, len(controls)


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--binary-only", action="store_true")
    args = parser.parse_args()
    image = X.load_image()
    result = {"sha256": X.SHA256, "binary": check_binary(image)}
    if not args.binary_only:
        result["emulation"], result["emulation_controls_rejected"] = check_emulation(image)
    for key, value in result.items():
        print(key, value)


if __name__ == "__main__":
    try:
        main()
    except ValueError as error:
        print("verify: " + str(error), file=sys.stderr)
        sys.exit(1)
