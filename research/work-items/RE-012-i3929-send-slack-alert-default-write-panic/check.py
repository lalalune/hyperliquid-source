#!/usr/bin/env python3
"""Check the node #115 bytes behind the send-slack-alert default-write panic README. Static: the target is only read."""
import hashlib
import importlib.util
import pathlib
import re
import sys

import capstone

ROOT = pathlib.Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "tools"))
import x86_115  # noqa: E402

# The LSDA row classifier of the landed packet (imported, not copied).
_spec = importlib.util.spec_from_file_location(
    "link_staking_exits", ROOT / "research/work-items/RE-008-node115-link-staking-second-write-exits/verify.py")
L = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(L)

SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"

# One instruction per anchor: mnemonic and capstone operand text, RIP-relative targets made absolute.
CODE = {
    # State defaults 0x150c020: one caller Location per tracker constructor.
    0x150C02B: ("lea", "rsi, [0x63fc1b8]", "Location crit_msg.rs:766:13"),
    0x150C035: ("call", "0x154a360", "CritMsgIgnores tracker"),
    0x150C03A: ("lea", "rsi, [0x63fc1d0]", "Location crit_msg.rs:767:13"),
    0x150C046: ("call", "0x1549e20", "BugAlertAcks tracker"),
    # Ignore tracker 0x154a360: the Location stays in r12 for the writer and the unwrap.
    0x154A371: ("mov", "r12, rsi", "keep the caller Location"),
    0x154A47A: ("mov", "rcx, r12", "Location to the writer"),
    0x154A47D: ("call", "0x1504c10", "default writer"),
    0x154A482: ("test", "rax, rax", "anyhow error word"),
    0x154A485: ("jne", "0x154a792", "Err: unwrap"),
    0x154A792: ("mov", "qword ptr [rsp + 0x38], rax", "error value"),
    0x154A797: ("lea", "rdi, [0x467008]", "unwrap message"),
    0x154A79E: ("lea", "rcx, [0x63fddd8]", "anyhow::Error Debug vtable"),
    0x154A7AA: ("mov", "esi, 0x2b", "message length 43"),
    0x154A7AF: ("mov", "r8, r12", "the caller Location"),
    0x154A7B2: ("call", "qword ptr [0x64df6a0]", "unwrap_failed"),
    # Ack tracker 0x1549e20: the same, sharing the unwrap block at 0x154a252.
    0x1549E31: ("mov", "r12, rsi", "keep the caller Location"),
    0x1549F3A: ("mov", "rcx, r12", "Location to the writer"),
    0x1549F3D: ("call", "0x1504330", "default writer"),
    0x1549F42: ("test", "rax, rax", "anyhow error word"),
    0x1549F45: ("jne", "0x154a252", "Err: unwrap"),
    0x154A252: ("mov", "qword ptr [rsp + 0x38], rax", "error value"),
    0x154A257: ("lea", "rdi, [0x467008]", "unwrap message"),
    0x154A25E: ("lea", "rcx, [0x63fddd8]", "anyhow::Error Debug vtable"),
    0x154A26A: ("mov", "esi, 0x2b", "message length 43"),
    0x154A26F: ("mov", "r8, r12", "the caller Location"),
    0x154A272: ("call", "qword ptr [0x64df6a0]", "unwrap_failed"),
    # Writer 0x1504c10: the parent is prepared before the write; an error skips the write.
    0x1504F36: ("call", "qword ptr [0x64e0928]", "is_dir of the parent"),
    0x1504F40: ("mov", "dword ptr [rsp + 0x40], 0x1ff", "DirBuilder mode 0o777"),
    0x1504F48: ("mov", "byte ptr [rsp + 0x44], 1", "recursive"),
    0x1504F58: ("call", "qword ptr [0x64e0940]", "DirBuilder::create"),
    0x1504F61: ("je", "0x1504f70", "created: write"),
    0x1504F69: ("call", "0x1500b90", "ensure_dirs error"),
    0x1504F6E: ("jmp", "0x1504f8c", "skip the write"),
    0x1504F86: ("call", "qword ptr [0x64e09e8]", "write_bytes_to_file"),
    # 0x1500b90: format `ensure_dirs {}: {}` and make a message-only anyhow error; drop the io error.
    0x1500BB5: ("mov", "rax, qword ptr [0x64df4b0]", "io::Error Display"),
    0x1500BC1: ("lea", "rdi, [0x431532]", "ensure_dirs {}: {}"),
    0x1500BCD: ("call", "0x150d950", "anyhow format_err"),
    0x1500BDA: ("call", "0x150c590", "drop the io::Error"),
    # 0x15026e0: the staged-write error, the same construction.
    0x1502722: ("lea", "rdi, [0x43caba]", "write_bytes_to_file {}, {}: {}"),
    0x150272E: ("call", "0x150d950", "anyhow format_err"),
    0x150273B: ("call", "0x150c590", "drop the io::Error"),
    # format_err 0x150d950: as_str fast path or fmt::format, then a message error.
    0x150D956: ("test", "dl, 1", "Arguments::as_str tag"),
    0x150D959: ("jne", "0x150d97c", "static str"),
    0x150D968: ("call", "qword ptr [0x64df6e8]", "alloc::fmt::format"),
    0x150D971: ("call", "0x14cbdd0", "anyhow from String"),
    0x150D985: ("jmp", "0x14cbe40", "anyhow from &'static str"),
    # anyhow::Error drop through the vtable: object_drop.
    0x154F290: ("mov", "rdi, qword ptr [rdi]", "ErrorImpl pointer"),
    0x154F296: ("jmp", "qword ptr [rax]", "object_drop"),
    # Lock holder pad 0x1544aca: unlock and resume.
    0x1544AD1: ("lock cmpxchg", "byte ptr [rbx], cl", "release the lock byte"),
    0x1544ADA: ("call", "0x63f0a50", "_Unwind_Resume"),
    # Worker pad 0x154c0a0: drop the holder guard and resume.
    0x154C0A8: ("call", "0x156f3b0", "drop the holder guard"),
    0x154C0B0: ("call", "0x63f0a50", "_Unwind_Resume"),
    # The case's sink call and lang_start_internal's panic status.
    0x2AE5D61: ("call", "qword ptr [0x64e0b18]", "critical-message sink"),
    0x5C99F92: ("mov", "ebx, 0x65", "exit status 101"),
}

DATA = {
    0x467008: b"called `Result::unwrap()` on an `Err` value",
    0x431532: b"\x0censure_dirs \xc0\x02: \xc0\x00",
    0x43CABA: b"\x14write_bytes_to_file \xc0\x02, \xc0\x02: \xc0\x00",
    0x434FAC: b"\x09\nthread '\xc0\x03' (\xc0\x0e) panicked at \xc0\x02:\n\xc0\x01\n\x00",
    0x949141: b"note: run with `RUST_BACKTRACE=1` environment variable to display a backtrace\n",
    0x43FEA4: b"base/src/crit_msg.rs",
    # Location words after the file pointer: length 20, line, column.
    0x63FC1C0: (20).to_bytes(8, "little") + (766).to_bytes(4, "little") + (13).to_bytes(4, "little"),
    0x63FC1D8: (20).to_bytes(8, "little") + (767).to_bytes(4, "little") + (13).to_bytes(4, "little"),
    # Debug vtable size and alignment: one 8-byte word.
    0x63FDDE0: (8).to_bytes(8, "little") + (8).to_bytes(8, "little"),
}

SLOTS = {
    0x63FC1B8: 0x43FEA4,  # Location 766 file
    0x63FC1D0: 0x43FEA4,  # Location 767 file
    0x64DF6A0: 0x1680C30,  # core::result::unwrap_failed
    0x63FDDD8: 0x154F290,  # Debug vtable: drop
    0x63FDDF0: 0x1457040,  # Debug vtable: anyhow::Error Debug
    0x64EFEB8: 0x150C020,  # crit_msg_state initializer
    0x64E0B18: 0x150B310,  # critical-message sink
    0x64E09E8: 0x15024A0,  # write_bytes_to_file
    0x64E0940: 0x5C8F4C0,  # DirBuilder::create
    0x64DF4B0: 0x5CA84B0,  # io::Error Display
    0x64DF6E8: 0x141E3A0,  # alloc::fmt::format
}

# Unwinding from the unwrap to the executor: (call site, caller FDE). No row may catch.
ROWS = [
    (0x154A7B2, 0x154A360), (0x154A272, 0x1549E20), (0x154A47D, 0x154A360), (0x1549F3D, 0x1549E20),
    (0x150C035, 0x150C020), (0x150C046, 0x150C020), (0x15449CF, 0x1544990), (0x154C04F, 0x154BEC0),
    (0x154C066, 0x154BEC0), (0x150B81C, 0x150B310), (0x2AE5D61, 0x2AE41E0),
]


def resolve(insn) -> str:
    end = insn.address + insn.size
    return re.sub(r"\[rip ([+-]) (0x[0-9a-f]+|\d+)\]",
                  lambda m: f"[{end + (1 if m[1] == '+' else -1) * int(m[2], 0):#x}]", insn.op_str)


def decode(md, data, at, address):
    o = at(address)
    return next(md.disasm(bytes(data[o : o + 16]), address), None)


def check(data, at, slots) -> list[str]:
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    bad = []
    for address, (mnemonic, operands, what) in CODE.items():
        insn = decode(md, data, at, address)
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


def rows(img, data, at) -> list[str]:
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    bad = []
    for site, caller in ROWS:
        fde = img.fde_at(site)
        insn = decode(md, data, at, site)
        kind = img.row_class(fde, site + insn.size)[0] if fde and fde["start"] == caller else "outside"
        if kind not in ("cleanup", "none", "no-lsda"):
            bad.append(f"{site:#x} in {caller:#x}: {kind}")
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
    img = L.Image(bytes(data))
    if bad := rows(img, data, at):
        sys.exit("\n".join(bad))
    print(f"{len(ROWS)} unwind rows from the unwraps to the executor are cleanup or none")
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

    # Control: a row that catches must be reported. Classify against a fake classifier answer.
    class Catching:
        def fde_at(self, site):
            return img.fde_at(site)

        def row_class(self, fde, ret):
            return ("action:catch", 0, ()) if ret == 0x150B821 else img.row_class(fde, ret)
    if rows(Catching(), data, at) != ["0x150b81c in 0x150b310: action:catch"]:
        sys.exit("a catching row was not reported")
    print(
        f"{len(CODE)} instruction anchors, {len(DATA)} data records and {len(SLOTS)} slots match; "
        f"{len(offsets)} changed bytes, {len(SLOTS)} moved slots and 1 catching row are each reported once"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
