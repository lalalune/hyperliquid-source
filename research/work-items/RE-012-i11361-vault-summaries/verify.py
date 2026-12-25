#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""RE-012 #11361: the #115 vaultSummaries cache rules that hl-node follows.

Static reading of the pinned ELF; the target is never executed. Each anchor is
an instruction decoded from its FDE start, compared without masks. The
observations are printed; observations.txt beside this file must equal the
output. With --controls, eight one-byte corruptions of the image must each
fail at least one anchor.
"""
import pathlib
import struct
import sys

from capstone import Cs, CS_ARCH_X86, CS_MODE_64

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import x86_115 as X  # noqa: E402

cs = Cs(CS_ARCH_X86, CS_MODE_64)

# (function, address, instruction text, note)
ANCHORS = [
    # Handler 0x2969340: the stage chain of RE-012-node115-vault-summaries-cache-read.
    (0x2969340, 0x296947f, "lea rax, [rip - 0x2367d52]", "label small_vault_summaries_get_len (0x601734)"),
    (0x2969340, 0x29694af, "call 0x29b8740", "cached record count [C + 0x6c0]"),
    (0x2969340, 0x29694b4, "cmp rax, r12", "against the vault count from num_vaults"),
    (0x2969340, 0x29694b7, "je 0x2969615", "equal counts skip compute and update"),
    (0x2969340, 0x2969610, "call 0x29d5ae0", "small_vault_summaries_update"),
    (0x2969340, 0x2969618, "call qword ptr [rip + 0x3b77372]", "GOT 0x64e0990: Utc::now"),
    (0x2969340, 0x29696c4, "cmovle rcx, rax", "milliseconds floored at zero"),
    (0x2969340, 0x29696c8, "sub rcx, 0x6ddd00", "less 7_200_000 ms"),
    (0x2969340, 0x29696cf, "cmovb rcx, rax", "saturating at zero"),
    # num_vaults payload: the vault table length.
    (0x2a366a0, 0x2a36776, "mov rax, qword ptr [rbx + 0xb00]", "Exchange"),
    (0x2a366a0, 0x2a3677d, "mov r14, qword ptr [rax + 0x15a0]", "vault table length"),
    # Builder iteration: the first clearinghouse is unwrapped for every record.
    (0x2382fa0, 0x2383024, "cmp qword ptr [r12 + 0x1340], 0", "clearinghouse count; zero panics"),
    (0x2382fa0, 0x238308c, "call qword ptr [rip + 0x4162006]", "GOT 0x64e5098: record builder 0x2ed78c0"),
    # Record builder 0x2ed78c0: sources in the vault value.
    (0x2ed78c0, 0x2ed78d7, "movzx r12d, byte ptr [rsi + 0xb4]", "isClosed"),
    (0x2ed78c0, 0x2ed7922, "call qword ptr [rip + 0x360fff8]", "GOT 0x64e7920: Vault::vault_equity"),
    (0x2ed78c0, 0x2ed798b, "mov esi, dword ptr [r15 + 0x80]", "creation date"),
    (0x2ed78c0, 0x2ed7992, "mov ecx, dword ptr [r15 + 0x84]", "creation seconds"),
    (0x2ed78c0, 0x2ed7999, "mov edx, dword ptr [r15 + 0x88]", "creation nanoseconds"),
    (0x2ed78c0, 0x2ed7a47, "cvtsi2sd xmm0, rax", "equity as f64"),
    (0x2ed78c0, 0x2ed7a4c, "divsd xmm0, qword ptr [rip - 0x2a7e0b4]", "divided by the f64 at 0x4599a0"),
    (0x2ed78c0, 0x2ed7a64, "movups xmm1, xmmword ptr [r15 + 0x8c]", "vaultAddress"),
    (0x2ed78c0, 0x2ed7a7c, "movups xmm1, xmmword ptr [r15 + 0xa0]", "leader"),
    # Filter 0x294ef80 of small_vault_summaries_get.
    (0x294ef80, 0x294efa9, "add r12, 0x5c", "r12 = record + 0x5c (leader)"),
    (0x294ef80, 0x294efb0, "cmp qword ptr [r12 - 0x1c], rdx", "record + 0x40 (createTimeMillis) against the cutoff"),
    (0x294ef80, 0x294efb5, "jae 0x294f017", "unsigned: kept when at least the cutoff"),
    (0x294ef80, 0x294efde, "cmp byte ptr [rsp], 1", "a request leader selects by leader alone"),
    # Startup: both init futures build the cache with 0x2504af0.
    (0x2aeaef0, 0x2aed998, "call 0x2504af0", "startup cache constructor"),
    (0x2cb6500, 0x2cb8fb8, "call 0x2504af0", "startup cache constructor"),
]
STRINGS = [
    (0x60172a, b"num_vaults"),
    (0x601734, b"small_vault_summaries_get_len"),
    (0x60170d, b"compute_small_vault_summaries"),
    (0x601751, b"small_vault_summaries_update"),
    (0x60176d, b"small_vault_summaries_get"),
]
F64 = [(0x4599a0, 1e6)]
# One byte each: the je condition, the cutoff immediate, the stride of the num_vaults read,
# the clearinghouse displacement, the closed-byte displacement, the 1e6 constant,
# the leader-tag compare and the startup call target.
CONTROLS = [0x29694b8, 0x29696cb, 0x2a36781, 0x2383028, 0x2ed78dc, 0x4599a6, 0x294efe1, 0x2aed999]


class Failure(Exception):
    pass


def decode(image, fn):
    """Instructions of the FDE at `fn`, decoded linearly to its exact end."""
    start, end = image.exact_fde(fn)
    if start != fn:
        raise Failure(f"no FDE starts at {fn:#x}")
    off = image.offset(start)
    out = {}
    at = start
    for ins in cs.disasm(bytes(image.blob[off:off + end - start]), start):
        out[ins.address] = ins
        at = ins.address + ins.size
    if at != end:
        raise Failure(f"{fn:#x}: decode stops at {at:#x}, FDE ends at {end:#x}")
    return (start, end), out


def check(image):
    lines = [f"Linux x86-64 node #115 {X.SHA256}"]
    fdes = {}
    for fn, va, text, note in ANCHORS:
        if fn not in fdes:
            fdes[fn] = decode(image, fn)
            lines.append(f"FDE {fdes[fn][0][0]:#x}..{fdes[fn][0][1]:#x}")
        ins = fdes[fn][1].get(va)
        if ins is None:
            raise Failure(f"{va:#x} is not an instruction boundary of {fn:#x}")
        got = f"{ins.mnemonic} {ins.op_str}".strip()
        if got != text:
            raise Failure(f"{va:#x}: {got!r} != {text!r}")
        lines.append(f"{va:#x} {ins.bytes.hex()} {got} ; {note}")
    for va, text in STRINGS:
        off = image.offset(va)
        if bytes(image.blob[off:off + len(text)]) != text:
            raise Failure(f"string at {va:#x}")
        lines.append(f"{va:#x} {text.decode()!r}")
    for va, value in F64:
        off = image.offset(va)
        got = struct.unpack("<d", bytes(image.blob[off:off + 8]))[0]
        if got != value:
            raise Failure(f"f64 at {va:#x}: {got!r}")
        lines.append(f"{va:#x} f64 {value!r}")
    return lines


def main():
    image = X.load_image()
    lines = check(image)
    if "--controls" in sys.argv:
        original = bytes(image.blob)
        for va in CONTROLS:
            blob = bytearray(original)
            blob[image.offset(va)] ^= 0x01
            image.blob = blob
            try:
                check(image)
            except Failure as failure:
                lines.append(f"control {va:#x}: rejected ({failure})")
            else:
                raise SystemExit(f"FAILED: control {va:#x} was not rejected")
        image.blob = original
    print("\n".join(lines))


if __name__ == "__main__":
    main()
