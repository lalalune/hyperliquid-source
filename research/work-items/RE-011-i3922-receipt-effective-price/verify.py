#!/usr/bin/env python3
"""RE-011 #3922: re-derive the receipt effectiveGasPrice facts from the pinned node #115 bytes.

Static checks: where both receipt callers take the base fee and excess blob gas they pass to the
assembler 0x171f7e0 as metadata +0x00/+0x10, then effective_price.py --check (price dispatch,
the three dynamic-fee arms, the alloy-eips Location, 33 interpreted receipts and 6 target
mutations). Nothing is executed.

    python3 -B research/work-items/RE-011-i3922-receipt-effective-price/verify.py
"""

import pathlib
import subprocess
import sys

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import x86_115 as x  # noqa: E402

# eth_getTransactionReceipt poll 0x2a26d40: the 0x378-byte record at 0xb40(%rsp) (copied whole
# at 0x2a27614) supplies metadata +0x00 (its +0x00), +0x10 (its +0x20) and +0x70 (its +0x238,
# the value the log map writes as blockTimestamp); the metadata is built at 0x6e0(%rsp) and
# passed as the third argument of `call *0x64e2248` at 0x2a27cf5.
POLL = (0x2A27599, 0x2A27CFB, [
    "2a27599:\tmovq\t0xe40(%rsp), %rax",
    "2a275a1:\tcmpq\t$0x2, %rax",
    "2a275a5:\tjne\t0x2a27e7c",
    "2a275cb:\tmovaps\t0xb40(%rsp), %xmm0",
    "2a275d3:\tmovaps\t%xmm0, 0x90(%rsp)",
    "2a275db:\tmovaps\t0xb60(%rsp), %xmm0",
    "2a275e3:\tmovaps\t%xmm0, 0x160(%rsp)",
    "2a275eb:\tmovq\t0xd78(%rsp), %rax",
    "2a275f3:\tmovq\t%rax, 0x18(%rsp)",
    "2a27607:\tleaq\t0xb40(%rsp), %rsi",
    "2a2760f:\tmovl\t$0x378, %edx",
    "2a27c11:\tmovaps\t0x90(%rsp), %xmm0",
    "2a27c19:\tmovaps\t%xmm0, 0x6e0(%rsp)",
    "2a27c21:\tmovaps\t0x160(%rsp), %xmm0",
    "2a27c29:\tmovaps\t%xmm0, 0x6f0(%rsp)",
    "2a27c81:\tmovq\t0x18(%rsp), %rax",
    "2a27c86:\tmovq\t%rax, 0x750(%rsp)",
    "2a27ce2:\tleaq\t0x6e0(%rsp), %rdx",
    "2a27cf5:\tcallq\t*0x3aba54d(%rip)",
])
# eth_getBlockReceipts mapper 0x294cfc0: metadata at 0x90(%rsp); +0x00 and +0x10 are 16-byte
# copies through the closure's pointers at +0x58 and +0x60, +0x68 the number (*closure+0x50),
# +0x70 the timestamp (*closure+0x68); third argument of the call at 0x294d1dd.
MAPPER = (0x294CFC0, 0x294D1E3, [
    "294cfdf:\tmovq\t%rsi, (%rsp)",
    "294cff5:\tmovq\t(%rsp), %rax",
    "294d013:\tmovq\t0x50(%rax), %rcx",
    "294d017:\tmovq\t%rcx, 0x40(%rsp)",
    "294d01c:\tmovq\t0x58(%rax), %rcx",
    "294d020:\tmovq\t%rcx, 0x38(%rsp)",
    "294d025:\tmovq\t0x60(%rax), %rcx",
    "294d029:\tmovq\t%rcx, 0x30(%rsp)",
    "294d02e:\tmovq\t0x68(%rax), %rcx",
    "294d032:\tmovq\t%rcx, 0x28(%rsp)",
    "294d15b:\tmovq\t0x38(%rsp), %rax",
    "294d160:\tmovups\t(%rax), %xmm0",
    "294d163:\tmovaps\t%xmm0, 0x90(%rsp)",
    "294d16b:\tmovq\t0x30(%rsp), %rax",
    "294d170:\tmovdqu\t(%rax), %xmm0",
    "294d174:\tmovdqa\t%xmm0, 0xa0(%rsp)",
    "294d1d2:\tleaq\t0x90(%rsp), %rdx",
    "294d1dd:\tcallq\t*0x3b95065(%rip)",
])


def disasm(start, stop):
    text = subprocess.run(["llvm-objdump", "-d", "--no-show-raw-insn", "--start-address=%#x" % start,
                           "--stop-address=%#x" % stop, str(x.BINARY)], capture_output=True, text=True,
                          check=True).stdout
    return [" ".join(line.split()) for line in text.splitlines()]


def main():
    image = x.load_image()
    checks = 0
    for start, stop, needles in (POLL, MAPPER):
        lines = disasm(start, stop)
        for needle in needles:
            norm = " ".join(needle.split())
            assert any(line.startswith(norm) for line in lines), needle
            checks += 1
    assert image.exact_fde(0x2A26D40) == (0x2A26D40, 0x2A28300)
    assert image.exact_fde(0x294CFC0) == (0x294CFC0, 0x294D432)
    checks += 2
    print("caller static checks: %d passed" % checks, flush=True)
    return subprocess.run([sys.executable, "-B", str(HERE / "effective_price.py"), "--check"]).returncode


if __name__ == "__main__":
    sys.exit(main())
