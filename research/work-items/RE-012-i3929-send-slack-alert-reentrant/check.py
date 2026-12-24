#!/usr/bin/env python3
"""Check the node #115 bytes behind the send-slack-alert re-entrant report README. Static: the target is only read."""
import hashlib
import pathlib
import re
import sys

import capstone

ROOT = pathlib.Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "tools"))
import x86_115  # noqa: E402

SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"

# One instruction per anchor: its mnemonic and the operand text capstone decodes
# (branch, call and RIP-relative targets are resolved to absolute addresses).
CODE = {
    # Sink 0x150b310: zero options word 0 goes to the crit_msg_state block.
    0x150B47E: ("test", "rsi, rsi", "options word 0"),
    0x150B481: ("je", "0x150b72c", "word 0 == 0: crit_msg_state block"),
    0x150B73A: ("mov", "eax, dword ptr [0x64efef8]", "Once state of the holder key"),
    0x150B744: ("cmp", "byte ptr [0x64efef0], 1", "holder key initialized"),
    0x150B74D: ("lea", "rdi, [0x63fddb8]", "thread-local holder list"),
    0x150B754: ("lea", "rsi, [0x64efed0]", "crit_msg_state holder key"),
    0x150B75B: ("call", "0x15d3ff0", "is the key held by this thread"),
    0x150B760: ("test", "al, al", "held?"),
    0x150B762: ("je", "0x150b7a8", "not held: lock through the worker"),
    0x150B764: ("lea", "rax, [0x64efec0]", "lazy name"),
    0x150B770: ("lea", "rax, [0x15ebba0]", "name Display"),
    0x150B77C: ("lea", "rdi, [0x448a8e]", "lazy mutex: {}\\n"),
    0x150B788: ("call", "qword ptr [0x64df4b8]", "_eprint"),
    0x150B78E: ("jmp", "0x150b848", "to the dropped-alert block, no lock"),
    0x150B7F9: ("lea", "rsi, [0x64efed0]", "worker key"),
    0x150B817: ("mov", "ecx, 1", "worker flag: skip the order report"),
    0x150B81C: ("call", "0x154bec0", "lock worker"),
    0x150B858: ("lea", "rax, [0x43fea4]", "site file base/src/crit_msg.rs"),
    0x150B864: ("mov", "qword ptr [rsp + 0x18], 0x14", "site file length 20"),
    0x150B86D: ("mov", "dword ptr [rsp + 0x20], 0x60", "site line 96"),
    0x150B875: ("mov", "edi, 1", "CLOCK_MONOTONIC"),
    0x150B87A: ("call", "0x5c842e0", "Instant::now"),
    0x150B887: ("call", "qword ptr [0x64e0a90]", "occurrence counter"),
    0x150B88D: ("cmp", "rax, 1", "Some(n)?"),
    0x150B891: ("jne", "0x150b91b", "None: return silently"),
    0x150B8AC: ("mov", "rax, qword ptr [0x64e0b10]", "message Display"),
    0x150B8BB: ("lea", "rax, [0x448b64]", "dropping alert: {}"),
    0x150B8E7: ("lea", "rax, [0x14ce760]", "Arguments Display"),
    0x150B8FD: ("mov", "rax, qword ptr [0x64e0a98]", "count Display"),
    0x150B909: ("lea", "rdi, [0x448b05]", "[error] {} n_occurrences={}\\n"),
    0x150B915: ("call", "qword ptr [0x64df4b8]", "_eprint"),
    # Worker 0x154bec0: register the holder, then lock, then drop the guard.
    0x154BEDC: ("cmp", "byte ptr [rsi + 0x20], 0", "key initialized"),
    0x154BEE0: ("je", "0x154c060", "plain lock"),
    0x154BF13: ("call", "0x15d3a10", "push the holder entry"),
    0x154BF1D: ("test", "bpl, bpl", "flag"),
    0x154BF20: ("jne", "0x154c049", "flag set: skip the order report"),
    0x154C04F: ("call", "0x1544990", "lock holder (runs the initializer and the handler)"),
    0x154C059: ("call", "0x156f3b0", "drop the holder guard"),
    # Holder test 0x15d3ff0: key words +0x18, +0x10, +0x8 and the bytes compared.
    0x15D4079: ("cmp", "qword ptr [r13 + rbx + 0x18], r12", "entry +0x18"),
    0x15D4080: ("cmp", "dword ptr [r13 + rbx + 0x10], r14d", "entry +0x10"),
    0x15D4087: ("cmp", "qword ptr [r13 + rbx + 8], r15", "entry +0x8"),
    0x15D409B: ("call", "qword ptr [0x64df9f8]", "bcmp of the key bytes"),
    0x15D40A5: ("mov", "al, 1", "held"),
    # Holder push 0x15d3a10: the 0x20-byte key, then the Location, at len * 0x38.
    0x15D3CA7: ("movups", "xmm0, xmmword ptr [r15]", "key words 0..0x10"),
    0x15D3CAB: ("movups", "xmm1, xmmword ptr [r15 + 0x10]", "key words 0x10..0x20"),
    0x15D3CE6: ("imul", "rcx, r13, 0x38", "entry offset"),
    0x15D3D0D: ("movups", "xmmword ptr [rax + rcx], xmm0", "store the key"),
    0x15D3D11: ("inc", "r13", "len + 1"),
    0x15D3D14: ("mov", "qword ptr [rbp + 0x18], r13", "store len"),
    # Once closure 0x15d2ed0: the key is marked initialized.
    0x15D2F59: ("mov", "byte ptr [rsp + 0x40], 1", "initialized byte (+0x20)"),
    # Ignore loader 0x154a360 Err: report, then keep the error in +0x48.
    0x154A5F0: ("lea", "rax, [0x43dc01]", "could not load file"),
    0x154A628: ("lea", "rsi, [0x43b857]", "{} wrapper"),
    0x154A640: ("call", "qword ptr [0x64e0b18]", "sink"),
    0x154A692: ("mov", "qword ptr [rbx + 0x48], rax", "error word kept"),
    # Ack loader 0x1549e20 Err: the same.
    0x154A0B0: ("lea", "rax, [0x43dc01]", "could not load file"),
    0x154A0E8: ("lea", "rsi, [0x43b857]", "{} wrapper"),
    0x154A100: ("call", "qword ptr [0x64e0b18]", "sink"),
    0x154A152: ("mov", "qword ptr [rbx + 0x48], rax", "error word kept"),
    # Handler 0x1509b70: a stored ignore error is reported before the matcher.
    0x1509EB0: ("cmp", "qword ptr [r12 + 0x78], 0", "ignore error word"),
    0x1509EF9: ("lea", "rax, [0x14c29f0]", "error Display adapter"),
    0x1509F08: ("lea", "rax, [0x443c67]", "Last load of FileModTimeTracker failed: {}"),
    0x1509F58: ("call", "qword ptr [0x64e0b18]", "sink"),
    0x1509F76: ("call", "qword ptr [0x64e0af8]", "matcher"),
    0x14C29F6: ("jmp", "0x1456ae0", "anyhow Display"),
    # read_typed text branches (both instances) and their error closures.
    0x1503852: ("call", "0x15040b0", "acks: read_to_string error"),
    0x15038A4: ("call", "0x15041b0", "acks: serde_json::from_str error"),
    0x1503BC2: ("call", "0x15040b0", "ignores: read_to_string error"),
    0x1503C14: ("call", "0x15041b0", "ignores: serde_json::from_str error"),
    0x15040D5: ("mov", "rax, qword ptr [0x64df4b0]", "io::Error Display"),
    0x15040E1: ("lea", "rdi, [0x43aa89]", "read_to_string: {}: {}"),
    0x15041E0: ("lea", "rdi, [0x434554]", "serde_json::from_str: {}: {}"),
}

DATA = {
    0x448A8E: b"\x0clazy mutex: \xc0\x01\n\x00",
    0x448B05: b"\x08[error] \xc0\x0f n_occurrences=\xc0\x01\n\x00",
    0x448B64: b"\x10dropping alert: \xc0\x00",
    0x43DC01: b"1could not load file, using default value. Error: \xc0\x00",
    0x443C67: b"(Last load of FileModTimeTracker failed: \xc0\x00",
    0x434554: b"\x16serde_json::from_str: \xc0\x02: \xc0\x00",
    0x43AA89: b"\x10read_to_string: \xc0\x02: \xc0\x00",
    0x43B857: b"\xc0\x00",
    0x43FEA4: b"base/src/crit_msg.rs",
    0x465B31: b"crit_msg_state",
    0x64EFEC8: b"\x0e\x00\x00\x00\x00\x00\x00\x00",  # name length 14
    0x62485D: b"stream did not contain valid UTF-8",
}

SLOTS = {
    0x64EFEC0: 0x465B31,  # lazy name pointer
    0x64DF4B8: 0x5C9B900,  # std::io::_eprint
    0x64E0A90: 0x1563D10,  # occurrence counter
    0x64E0B18: 0x150B310,  # critical-message sink
    0x64DFC28: 0x1457050,  # anyhow Display
    0x6401190: 0x15D2ED0,  # Once closure of the holder key
}

FDES = [0x150B310, 0x154BEC0, 0x15D3FF0, 0x15D3A10, 0x15D2ED0, 0x1549E20, 0x154A360, 0x1503670, 0x15039E0,
        0x15040B0, 0x15041B0, 0x14C29F0]
# The thread-local byte fs:[-0x638] tested at 0x150b3bb. Its only stores in .text.
TLS_WRITERS = [0x27745A8, 0x56185F8, 0x56186D8]
# Bodies between the case and the reports; none of them may store that byte.
PATH = [0x150B310, 0x154BEC0, 0x1544990, 0x1509B70, 0x150C020, 0x1549E20, 0x154A360, 0x1503670, 0x15039E0,
        0x15D3A10, 0x15D3FF0]


def resolve(insn) -> str:
    """Rewrite `[rip +/- d]` as the absolute address it reaches."""
    end = insn.address + insn.size
    return re.sub(r"\[rip ([+-]) (0x[0-9a-f]+|\d+)\]",
                  lambda m: f"[{end + (1 if m[1] == '+' else -1) * int(m[2], 0):#x}]", insn.op_str)


def check(data, at, slots) -> list[str]:
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    bad = []
    for address, (mnemonic, operands, what) in CODE.items():
        o = at(address)
        insn = next(md.disasm(bytes(data[o : o + 16]), address), None)
        got = (insn.mnemonic, resolve(insn)) if insn else None
        if got != (mnemonic, operands):
            bad.append(f"{address:#x} {what}: {got}")
    for address, want in DATA.items():
        o = at(address)
        if bytes(data[o : o + len(want)]) != want:
            bad.append(f"data {address:#x}")
    for slot, target in SLOTS.items():
        if slots.get(slot) != target:
            bad.append(f"slot {slot:#x} is not {target:#x}")
    return bad


def tls_stores(text_base, text):
    """Every `mov byte ptr fs:[reg], imm` whose register was just loaded with -0x638."""
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    found, start = [], 0
    needle = (-0x638 & 0xFFFFFFFF).to_bytes(4, "little")
    while (i := text.find(needle, start)) >= 0:
        start = i + 1
        for back in range(3, 8):
            first = list(md.disasm(text[i - back : i - back + 32], text_base + i - back, 3))
            if first and first[0].op_str.endswith("0xfffffffffffff9c8") and first[0].address + first[0].size == text_base + i + 4:
                reg = first[0].op_str.split(",")[0]
                found += [x.address for x in first[1:] if x.mnemonic == "mov" and x.op_str.startswith(f"byte ptr fs:[{reg}]")]
                break
    return found


def main() -> int:
    image = x86_115.load_image()
    data = image.blob
    if hashlib.sha256(data).hexdigest() != SHA256:
        sys.exit("wrong target")
    at = image.offset
    slots = image.relative()
    extents = {start: image.exact_fde(start) for start in set(FDES + PATH)}
    if bad := check(data, at, slots):
        sys.exit("\n".join(bad))
    base, text = image.text_bytes()
    writers = tls_stores(base, text)
    if writers != TLS_WRITERS:
        sys.exit(f"thread-local byte stores changed: {[hex(w) for w in writers]}")
    inside = [hex(w) for w in writers for s in PATH if extents[s][0] <= w < extents[s][1]]
    if inside:
        sys.exit(f"a path body stores the thread-local byte: {inside}")
    print(f"fs:[-0x638] stores: {[hex(w) for w in writers]}, none inside the {len(PATH)} path FDEs")
    # Each control changes one byte (or one relocation) and must be reported once.
    offsets = [at(address) + 1 for address in CODE]
    offsets += [at(address) + len(want) - 1 for address, want in DATA.items()]
    changed = bytearray(data)
    for offset in offsets:
        changed[offset] ^= 1
        if len(check(changed, at, slots)) != 1:
            sys.exit(f"a changed byte at {offset:#x} was not reported once")
        changed[offset] ^= 1
    for slot in SLOTS:
        moved = dict(slots)
        moved[slot] += 1
        if len(check(data, at, moved)) != 1:
            sys.exit(f"a moved slot {slot:#x} was not reported once")
    # A planted store `mov byte ptr fs:[rax], 1` after the sink's own load must be found.
    planted = bytearray(data)
    o = at(0x150B3BB)
    planted[o : o + 4] = bytes.fromhex("64c60001")
    if tls_stores(base, bytes(planted[at(base) : at(base) + len(text)])) != sorted(TLS_WRITERS + [0x150B3BB]):
        sys.exit("a planted thread-local store was not found")
    print(
        f"{len(CODE)} instruction anchors, {len(DATA)} data strings, {len(SLOTS)} slots and "
        f"{len(extents)} FDE starts match; {len(offsets)} changed bytes, {len(SLOTS)} moved slots and "
        f"1 planted store are each reported once"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
