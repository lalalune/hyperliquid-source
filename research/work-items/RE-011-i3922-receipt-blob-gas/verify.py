#!/usr/bin/env python3
"""RE-011 #3922: re-derive where the #115 receipt builder takes blobGasUsed from.

Static checks on the pinned node #115 bytes (nothing is executed): the assembler 0x171f7e0
builds the builder's input at 0x20(%rsp) from the 0x78-byte metadata (third argument), the
0x28-byte receipt row (fourth argument, copied to input +0x78..+0xa0) and the transaction
pointer (second argument, input +0xa0); the builder 0x16c1830 reads the blob count only through
that transaction pointer (+0xc0), behind the 16-byte tag-3 test, and stores blobGasUsed None on
every other tag. With --rust it also runs the evm-rpc receipt replays and rust_mutations.py.

    python3 -B research/work-items/RE-011-i3922-receipt-blob-gas/verify.py [--rust]
"""

import os
import pathlib
import subprocess
import sys

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import x86_115 as x  # noqa: E402

ASSEMBLER = (0x171F7E0, 0x171FA80, [
    "171f7fd:\tmovq\t%rsi, %r12",          # second argument: the transaction
    "171f7f7:\tmovq\t%rcx, %rbx",          # fourth argument: the 0x28-byte receipt row
    "171f7fa:\tmovq\t%rdx, %r15",          # third argument: the metadata
    "171f9b9:\tmovq\t0x20(%rbx), %rcx",
    "171f9bd:\tmovq\t%rcx, 0xb8(%rsp)",    # row +0x20 -> input +0x98
    "171f9c5:\tmovups\t(%rbx), %xmm0",
    "171f9c8:\tmovups\t0x10(%rbx), %xmm1",
    "171f9cc:\tmovups\t%xmm1, 0xa8(%rsp)", # row +0x10 -> input +0x88
    "171f9d4:\tmovups\t%xmm0, 0x98(%rsp)", # row +0x00 -> input +0x78
    "171f9f3:\tmovq\t%r12, 0xc0(%rsp)",    # transaction pointer -> input +0xa0
    "171fa0b:\tmovups\t(%r15), %xmm0",
    "171fa53:\tmovq\t0x70(%r15), %rax",
    "171fa57:\tmovq\t%rax, 0x90(%rsp)",    # metadata +0x00..+0x78 -> input +0x00..+0x78
    "171fa6a:\tleaq\t0x20(%rsp), %rsi",
    "171fa7a:\tcallq\t0x16c1830",
])
BUILDER = (0x16C1830, 0x16C1A15, [
    "16c1865:\tmovq\t0xa0(%rsi), %r14",    # transaction pointer
    "16c18ce:\tmovups\t0x78(%rsi), %xmm0", # receipt row +0x00..+0x10
    "16c18d2:\tmovdqu\t0x88(%rsi), %xmm1", # receipt row +0x10..+0x20
    "16c18bf:\tmovq\t0x98(%rsi), %rax",    # receipt row +0x20..+0x28 (status, type)
    "16c191d:\tmovdqa\t(%r14), %xmm0",
    "16c1922:\tpcmpeqb\t-0x126c1fa(%rip), %xmm0",
    "16c192e:\tcmpl\t$0xffff, %eax",
    "16c1957:\tjne\t0x16c19d3",
    "16c1959:\tmovq\t0xc0(%r14), %rsi",    # blob hash count of the transaction
    "16c1963:\tshrq\t$0x2f, %rax",
    "16c1967:\tjne\t0x16c338c",
    "16c196d:\tshlq\t$0x11, %rsi",
    "16c19d6:\tmovq\t$0x0, 0x30(%rsp)",    # other tags: blobGasUsed None
    "16c19df:\tmovq\t$0x0, 0x8(%rsp)",     # and blobGasPrice None
    "16c19fd:\tmovl\t$0x1, %ecx",
    "16c1a02:\tmovq\t%rcx, 0x30(%rsp)",    # tag 3: blobGasUsed Some
    "16c1a07:\tmovq\t$0x0, 0x8(%rsp)",
])


def disasm(start, stop):
    text = subprocess.run(["llvm-objdump", "-d", "--no-show-raw-insn", "--start-address=%#x" % start,
                           "--stop-address=%#x" % stop, str(x.BINARY)], capture_output=True, text=True,
                          check=True).stdout
    return [" ".join(line.split()) for line in text.splitlines()]


def main():
    image = x.load_image()
    checks = 0
    for start, stop, needles in (ASSEMBLER, BUILDER):
        lines = disasm(start, stop)
        for needle in needles:
            norm = " ".join(needle.split())
            assert any(line.startswith(norm) for line in lines), needle
            checks += 1
        if start == 0x16C1830:
            # The only reads of input +0x78..+0xa0 are the three copies above (no blob field in
            # the row), and the only read through the transaction at +0xc0 is 0x16c1959 within
            # this prologue window.
            assert sum("0xc0(%r14)" in line for line in lines) == 1
            assert sum(any("%s(%%rsi)" % off in line for off in ("0x78", "0x88", "0x98")) for line in lines) == 3
            checks += 2
    off = image.offset(0x455730)
    assert image.blob[off:off + 16] == bytes([3]) + bytes(15), image.blob[off:off + 16].hex()
    assert image.exact_fde(0x16C1830) == (0x16C1830, 0x16C33E5)
    assert image.exact_fde(0x171F7E0) == (0x171F7E0, 0x171FB30)
    checks += 3
    print("static checks: %d passed" % checks, flush=True)
    if "--rust" not in sys.argv:
        return 0
    env = dict(os.environ, CARGO_TARGET_DIR=str(ROOT / "work" / "target"))
    run = subprocess.run(["cargo", "+1.95.0", "test", "--offline", "--locked", "--test", "receipt_logs_115",
                          "--test", "receipt_effective_price_115"], cwd=ROOT / "src" / "evm-rpc", env=env)
    if run.returncode:
        return run.returncode
    return subprocess.run([sys.executable, "-B", str(HERE / "rust_mutations.py")], cwd=ROOT).returncode


if __name__ == "__main__":
    sys.exit(main())
