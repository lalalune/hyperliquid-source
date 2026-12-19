"""RE-011 #3918: static checks of the #115 end-of-block effect order (0x2c71250) and the Rust replays
that wire the builders' log scan and receipt gas into src/evm/src/executor.rs.

Run from the repository root:  python3 -B research/work-items/RE-011-i3918-executor-l1-wiring/verify.py
Add --no-cargo to skip the cargo tests.
"""
from bisect import bisect_right
from hashlib import sha256
from io import BytesIO
from pathlib import Path
from struct import unpack_from
import subprocess
import sys

import capstone as cs
from elftools.elf.elffile import ELFFile

if not __debug__:
    raise SystemExit("run without -O")

TARGET = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
raw = Path("artifacts/node/115/hl-node").read_bytes()
assert sha256(raw).hexdigest() == TARGET, "not node #115"
elf = ELFFile(BytesIO(raw))
assert elf["e_machine"] == "EM_X86_64" and elf.little_endian
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True
print("RE-011 #115", TARGET, "capstone", cs.__version__)


def section(name):
    s = elf.get_section_by_name(name)
    return s["sh_addr"], s["sh_offset"], s["sh_size"]


def read(va, size):
    for name in (".text", ".eh_frame_hdr", ".eh_frame", ".rodata"):
        addr, off, sz = section(name)
        if addr <= va and va + size <= addr + sz:
            return raw[off + va - addr: off + va - addr + size]
    raise ValueError(hex(va))


def fde_extent(pc):
    """The FDE covering pc, from the .eh_frame_hdr binary-search table (datarel sdata4 pairs)."""
    hdr, _, _ = section(".eh_frame_hdr")
    version, ptr_enc, cnt_enc, tbl_enc = read(hdr, 4)
    assert (version, cnt_enc, tbl_enc) == (1, 0x03, 0x3B), "unexpected .eh_frame_hdr encoding"
    count = unpack_from("<I", read(hdr + 8, 4))[0]
    table = read(hdr + 12, 8 * count)
    starts = [hdr + unpack_from("<i", table, 8 * i)[0] for i in range(count)]
    i = bisect_right(starts, pc) - 1
    fde = hdr + unpack_from("<i", table, 8 * i + 4)[0]
    length, _cie, begin, size = unpack_from("<IIiI", read(fde, 16))
    start = fde + 8 + begin
    assert start == starts[i]
    return start, start + size


start, end = fde_extent(0x2c71250)
assert (start, end) == (0x2c71250, 0x2c71ea5), (hex(start), hex(end))
code = read(start, end - start)
ins = {i.address: i for i in md.disasm(code, start)}
assert sum(i.size for i in ins.values()) == len(code), "linear decode does not cover the FDE"
print(f"FDE [{start:#x},{end:#x}) {end - start} bytes sha256 {sha256(code).hexdigest()}")


def checks(ins, verbose=True):
    def at(va, text):
        i = ins[va]
        got = f"{i.mnemonic} {i.op_str}"
        assert got == text, f"{va:#x}: {got!r} != {text!r}"
        if verbose:
            print(f"{va:x} {i.bytes.hex():24} {got}")

    # The builder is called with its sret at rsp+0x508; the deposits Vec (sret+0x00: cap, ptr, len) is moved to
    # rsp+0x30/0x38/0x40 and the CoreWriter Vec (sret+0x18) to rsp+0x60/0x68/0x70.
    at(0x2c71326, "lea rdi, [rsp + 0x508]")
    at(0x2c71336, "call 0x29a6b90")
    at(0x2c7135b, "mov r15, qword ptr [rsp + 0x518]")
    at(0x2c71363, "mov qword ptr [rsp + 0x40], r15")
    at(0x2c71368, "movups xmm0, xmmword ptr [rsp + 0x508]")
    at(0x2c71370, "movaps xmmword ptr [rsp + 0x30], xmm0")
    at(0x2c71375, "mov rax, qword ptr [rsp + 0x530]")
    at(0x2c7137d, "mov qword ptr [rsp + 0x70], rax")
    at(0x2c71382, "movups xmm0, xmmword ptr [rsp + 0x520]")
    at(0x2c7138a, "movaps xmmword ptr [rsp + 0x60], xmm0")
    # One output Vec of 0x130-byte items, capacity deposits.len + actions.len.
    at(0x2c71746, "mov rbx, qword ptr [rsp + 0x40]")
    at(0x2c7174b, "mov r13, qword ptr [rsp + 0x70]")
    at(0x2c71750, "lea r15, [rbx + r13]")
    at(0x2c71754, "imul rsi, r15, 0x130")
    at(0x2c71779, "mov qword ptr [rsp + 0x80], r13")
    at(0x2c717a6, "mov qword ptr [rsp + 8], r15")
    at(0x2c717ab, "mov qword ptr [rsp + 0x10], rax")
    at(0x2c717b0, "mov qword ptr [rsp + 0x18], 0")
    # First loop: the deposits (0x48-byte stride), each written as item [rsp+0x18] of the output, len + 1.
    at(0x2c717cd, "test rbx, rbx")
    at(0x2c717d0, "je 0x2c71b52")
    at(0x2c71810, "imul rdi, r12, 0x130")
    at(0x2c71817, "add rdi, qword ptr [rsp + 0x10]")
    at(0x2c7181c, "mov edx, 0x130")
    at(0x2c71826, "inc r12")
    at(0x2c71829, "mov qword ptr [rsp + 0x18], r12")
    at(0x2c7182e, "add r15, 0x48")
    at(0x2c71832, "cmp r15, qword ptr [rsp]")
    at(0x2c7183e, "je 0x2c71b52")
    # Only after the deposit loop: free the deposits buffer, then the CoreWriter loop (0x128-byte stride) writes
    # into the same output after the deposits.
    at(0x2c71b52, "mov rax, qword ptr [rsp + 0x20]")
    at(0x2c71b6b, "call qword ptr [rip + 0x386d92f]")
    at(0x2c71b76, "mov rbx, qword ptr [rsp + 0x68]")
    at(0x2c71b7b, "mov rcx, qword ptr [rsp + 0x80]")
    at(0x2c71b83, "imul r12, rcx, 0x128")
    at(0x2c71bd0, "imul rdi, r13, 0x130")
    at(0x2c71bd7, "add rdi, qword ptr [rsp + 0x10]")
    at(0x2c71bdc, "mov edx, 0x130")
    at(0x2c71bea, "inc r13")
    at(0x2c71bed, "mov qword ptr [rsp + 0x18], r13")
    at(0x2c71bf2, "add rbx, 0x128")
    at(0x2c71c10, "cmp rax, 0xe2")
    # Nothing in the deposit loop jumps into the CoreWriter loop, and the CoreWriter loop is only entered at
    # 0x2c71b52 (from the empty-deposits test or the deposit loop's end).
    into = [a for a, i in ins.items()
            if i.group(cs.CS_GRP_JUMP) and i.operands[0].type == cs.CS_OP_IMM
            and 0x2c71b52 <= i.operands[0].imm < 0x2c71cca and not 0x2c71b52 <= a < 0x2c71cca]
    assert sorted(into) == [0x2c717d0, 0x2c7183e], [hex(a) for a in into]
    if verbose:
        print("entries into the CoreWriter loop:", ", ".join(hex(a) for a in sorted(into)))


checks(ins)

# Corruption controls: each one-byte change must make the checks fail.
for va, old, new in [(0x2c7183f, 0x84, 0x85), (0x2c71831, 0x48, 0x40), (0x2c71b86, 0x28, 0x30)]:
    bad = bytearray(code)
    assert bad[va - start] == old, hex(va)
    bad[va - start] = new
    mut = {i.address: i for i in md.disasm(bytes(bad), start)}
    try:
        checks(mut, verbose=False)
    except (AssertionError, KeyError):
        print(f"PASS mutation {va:#x} {old:#04x} -> {new:#04x} detected")
    else:
        raise AssertionError(f"mutation {va:#x} not detected")

pins = {
    "research/work-items/RE-011-i3918-builder-log-scan/cases.tsv":
        "c97399657becefd00ca0c36a6fb21746dc34a798926c737057a20e1feafae68f",
}
for path, digest in pins.items():
    assert sha256(Path(path).read_bytes()).hexdigest() == digest, path
    print("pinned", path, digest)

if "--no-cargo" not in sys.argv:
    tests = ["executor_log_scan_115", "builder_log_scan_115", "builder_receipt_row_115", "received_gate", "executor"]
    cmd = ["cargo", "+1.95.0", "test", "--offline", "--locked", "--manifest-path", "src/evm/Cargo.toml"]
    for t in tests:
        cmd += ["--test", t]
    subprocess.run(cmd, check=True)
print("OK")
