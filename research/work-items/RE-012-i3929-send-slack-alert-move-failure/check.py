#!/usr/bin/env python3
"""Check the node #115 bytes behind the send-slack-alert move-failure README. Static: the target is only read."""
import hashlib
import pathlib
import re
import sys

import capstone

ROOT = pathlib.Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "tools"))
import x86_115  # noqa: E402

SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"

# One instruction per anchor: mnemonic and capstone operand text, RIP-relative targets made absolute.
CODE = {
    # 0x15024a0: the move is the last call, and its result is returned unchanged.
    0x150264B: ("call", "qword ptr [0x64e0a00]", "move 0x1502da0"),
    0x1502651: ("mov", "rsi, qword ptr [rsp + 8]", "free the staged path, rax kept"),
    0x150267D: ("ret", "", "return the move result"),
    # Move 0x1502da0: metadata of the staged path; its error becomes `mv {}`.
    0x1502DCF: ("call", "qword ptr [0x64e0930]", "metadata"),
    0x1502DD5: ("cmp", "dword ptr [rsp + 0x30], 2", "metadata error tag"),
    0x1502DDA: ("je", "0x1502ebf", "metadata error"),
    0x1502EE0: ("call", "0x150c590", "drop the io::Error"),
    0x1502F01: ("lea", "rax, [0x446b0f]", "mv {}"),
    0x1502F24: ("lea", "rax, [0x14ce760]", "Arguments Display"),
    0x1502F30: ("lea", "rsi, [0x43b857]", "{}"),
    0x1502F47: ("call", "qword ptr [0x64df6e8]", "alloc::fmt::format"),
    0x1502F50: ("call", "0x14cbdd0", "anyhow from String"),
    # Move: the words mv, staged, destination are rendered and run with output tag 0.
    0x1502E07: ("lea", "rax, [0x465a0c]", "mv"),
    0x1502E13: ("mov", "qword ptr [rsp + 0x38], 2", "length 2"),
    0x1502E35: ("mov", "byte ptr [rsp + 7], 0", "renderer flag 0"),
    0x1502E49: ("call", "0x15b0450", "shlex renderer"),
    0x1502E59: ("jo", "0x1502f5a", "renderer error niche"),
    0x1502E81: ("mov", "byte ptr [rsp + 0xf8], 0", "output tag 0"),
    0x1502E91: ("call", "qword ptr [0x64e0a20]", "runner 0x1535fd0"),
    # Runner 0x1535fd0: shell_rs_out first, then the text checks.
    0x1535FE9: ("movzx", "ebp, byte ptr [rdi + 0x18]", "output tag"),
    0x1536023: ("call", "qword ptr [0x64df6e8]", "shell_rs_out/{}"),
    0x153604C: ("call", "qword ptr [0x64e09f0]", "staging path 0x1502f90"),
    0x1536072: ("call", "qword ptr [0x64e0028]", "ensure_dirs 0x15020f0"),
    0x153607E: ("je", "0x15360c9", "prepared"),
    0x15360D3: ("lea", "rdi, [0x45a0f0]", "2>&1"),
    0x15360DA: ("mov", "esi, 4", "needle length 4"),
    0x15360E5: ("call", "0x1531e30", "substring test"),
    0x1536100: ("cmp", "byte ptr [r14], 0x28", "starts with ("),
    0x153610A: ("cmp", "byte ptr [r14 + r12 - 1], 0x29", "ends with )"),
    0x153611B: ("test", "bpl, bpl", "output tag 0 branch"),
    0x1536190: ("lea", "rsi, [0x44e478]", "({}) > /dev/null 2>&1"),
    0x15361A4: ("call", "qword ptr [0x64df6e8]", "alloc::fmt::format"),
    0x15361C3: ("mov", "r12b, 1", "wrapped text owned"),
    # Runner: /bin/sh -c <wrapped>, spawned with inherited stdio and stdin.
    0x15361F1: ("lea", "rax, [0x466ada]", "-c"),
    0x15361FB: ("mov", "qword ptr [r14 + 8], 2", "length 2"),
    0x153621C: ("lea", "rsi, [0x466adc]", "/bin/sh"),
    0x153622B: ("mov", "edx, 7", "length 7"),
    0x1536230: ("call", "qword ptr [0x64e0ee0]", "Command::new"),
    0x1536240: ("mov", "r13, qword ptr [0x64e0ee8]", "Command::arg"),
    0x153628B: ("xor", "edx, edx", "default Stdio 0"),
    0x153628D: ("mov", "ecx, 1", "needs stdin"),
    0x1536292: ("call", "0x5c84a40", "spawn"),
    0x15362A8: ("call", "0x1536620", "spawn error"),
    0x15362FA: ("call", "0x5c94a80", "Process::wait"),
    0x1536314: ("call", "0x15366a0", "wait error"),
    0x15363B6: ("mov", "ebx, dword ptr [rsp + 0x24]", "raw status"),
    0x1536403: ("test", "ebx, ebx", "status zero"),
    0x1536405: ("jne", "0x15364f5", "nonzero: fail"),
    0x1536502: ("lea", "rax, [0x1500960]", "String Display"),
    0x1536511: ("lea", "rdi, [0x4345c9]", "Shell::wait_inner failed, cmd: {}"),
    0x1536520: ("call", "0x153dd10", "anyhow format_err"),
    0x1536651: ("lea", "rdi, [0x43367f]", "spawn error {}: {}"),
    0x153665D: ("call", "0x153dd10", "anyhow format_err"),
    0x15366D1: ("lea", "rdi, [0x438878]", "wait error {}: {}"),
    0x15366DD: ("call", "0x153dd10", "anyhow format_err"),
    # 0x15020f0 uses the ensure_dirs error 0x1500b90.
    0x15021B5: ("call", "0x1500b90", "ensure_dirs {}: {}"),
    # format_err 0x153dd10: as_str fast path or fmt::format, then a message error.
    0x153DD16: ("test", "dl, 1", "Arguments::as_str tag"),
    0x153DD28: ("call", "qword ptr [0x64df6e8]", "alloc::fmt::format"),
    0x153DD31: ("call", "0x14cbdd0", "anyhow from String"),
    0x153DD45: ("jmp", "0x14cbe40", "anyhow from &'static str"),
    # 0x1500960: Display of a String's bytes.
    0x1500966: ("mov", "rsi, qword ptr [rcx + 8]", "String pointer"),
    0x1500971: ("jmp", "qword ptr [0x64df720]", "str Display"),
}

DATA = {
    0x465A0C: b"mv",
    0x446B0F: b"\x03mv \xc0\x00",
    0x43B857: b"\xc0\x00",
    0x446BB2: b"\x0dshell_rs_out/\xc0\x00",
    0x45A0F0: b"2>&1",
    0x43CAD9: b"\x0dinvalid cmd: \xc0\x00",
    0x44E478: b"\x01(\xc0\x12) > /dev/null 2>&1\x00",
    0x466ADA: b"-c/bin/sh",
    0x4345C9: b"\x1fShell::wait_inner failed, cmd: \xc0\x00",
    0x43367F: b"\x0cspawn error \xc0\x02: \xc0\x00",
    0x438878: b"\x0bwait error \xc0\x02: \xc0\x00",
}

SLOTS = {
    0x64E0A00: 0x1502DA0,  # move
    0x64E0A20: 0x1535FD0,  # shell runner
    0x64E0930: 0x5C9C810,  # metadata
    0x64E0028: 0x15020F0,  # ensure_dirs
    0x64E09F0: 0x1502F90,  # staging path
    0x64E0EE0: 0x5C94CB0,  # Command::new
    0x64E0EE8: 0x5C94BB0,  # Command::arg
    0x64DF720: 0x167FA70,  # str Display
    0x64DF6E8: 0x141E3A0,  # alloc::fmt::format
}


def resolve(insn) -> str:
    end = insn.address + insn.size
    return re.sub(r"\[rip ([+-]) (0x[0-9a-f]+|\d+)\]",
                  lambda m: f"[{end + (1 if m[1] == '+' else -1) * int(m[2], 0):#x}]", insn.op_str)


def check(data, at, slots) -> list[str]:
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    bad = []
    for address, (mnemonic, operands, what) in CODE.items():
        o = at(address)
        insn = next(md.disasm(bytes(data[o : o + 16]), address), None)
        if ((insn.mnemonic, resolve(insn)) if insn else None) != (mnemonic, operands):
            bad.append(f"{address:#x} {what}")
    for address, want in DATA.items():
        o = at(address)
        if bytes(data[o : o + len(want)]) != want:
            bad.append(f"data {address:#x}")
    for slot, target in SLOTS.items():
        if slots.get(slot) != target:
            bad.append(f"slot {slot:#x} is not {target:#x}")
    return bad


def main() -> int:
    image = x86_115.load_image()
    data = image.blob
    if hashlib.sha256(data).hexdigest() != SHA256:
        sys.exit("wrong target")
    at = image.offset
    slots = image.relative()
    if bad := check(data, at, slots):
        sys.exit("\n".join(bad))
    for start, end in [(0x1502DA0, 0x1502F82), (0x1535FD0, 0x153661E), (0x15024A0, 0x15026D1)]:
        fde = image.exact_fde(start)
        if not fde or (fde[0], fde[1]) != (start, end):
            sys.exit(f"FDE {start:#x}..{end:#x}: {fde}")
    print(f"{len(CODE)} instruction anchors, {len(DATA)} data records and {len(SLOTS)} slots match")
    # Controls: every changed byte and every moved slot must be reported exactly once.
    offsets = [at(address) + 1 for address in CODE if CODE[address][0] != "ret"]
    offsets += [at(address) for address in CODE if CODE[address][0] == "ret"]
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
    print(f"controls: {len(offsets)} one-bit changes and {len(SLOTS)} moved slots each reported once")
    return 0


if __name__ == "__main__":
    sys.exit(main())
