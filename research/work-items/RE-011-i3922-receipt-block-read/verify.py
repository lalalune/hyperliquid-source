#!/usr/bin/env python3
"""RE-011 #3922: re-derive what eth_getTransactionReceipt replies when the transaction's block
cannot be read on node #115.

Static checks on the pinned bytes (llvm-objdump, tools/x86_115.py; nothing is executed): the
handler 0x2a26d40 hands the height from the transaction lookup to the block-read future
0x2a191e0, which runs the blocking task 0x2b2be60 over the block reader 0x2698f40; a missing,
unreadable or undecodable block becomes reader error 0 with the height, store error 0x27 and the
converter 0x1705060. Then convert.py --check runs the converter on that error (5 vectors, 3
target mutations). With --rust it also runs the evm-rpc replay and rust_mutations.py.

    python3 -B research/work-items/RE-011-i3922-receipt-block-read/verify.py [--rust]
"""

import os
import pathlib
import subprocess
import sys

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import x86_115 as x  # noqa: E402

FDES = {0x2A26D40: 0x2A28300, 0x2A191E0: 0x2A195A7, 0x2B3DDB0: 0x2B3E09B, 0x2B2BE60: 0x2B2C4F1,
        0x2698F40: 0x26990CA, 0x2698760: 0x2698B16, 0x1705060: 0x170517C, 0x174C930: 0x174CBBD,
        0x16940B0: 0x16941D9, 0x1725FE0: 0x1725FE9}
NEEDLES = {
    # eth_getTransactionReceipt poll: transaction lookup, height into the block-read future.
    0x2A26D40: [
        "2a27112:\tleaq\t0x3a1deaf(%rip), %rcx",   # Location 0x6444fc8 evm_store.rs:369:66
        "2a2712c:\tcallq\t0x2698760",
        "2a27131:\tcmpl\t$0x1, 0x760(%rsp)",
        "2a2713e:\tjne\t0x2a27849",
        "2a27149:\tmovdqu\t0x768(%rsp), %xmm0",
        "2a27152:\tmovdqu\t%xmm0, 0x1a8(%rbx)",
        "2a2708b:\tleaq\t0xc8(%rbx), %rdi",
        "2a27097:\tmovq\t%rdi, 0x90(%rsp)",
        "2a271c9:\tmovq\t0x1a8(%rbx), %rax",
        "2a271d0:\tmovq\t%rax, 0x160(%rsp)",
        "2a2723b:\tmovq\t0x160(%rsp), %rax",
        "2a27243:\tmovq\t%rax, 0xf0(%rbx)",       # future +0x28: the height
        "2a27272:\tmovq\t0x90(%rsp), %r13",
        "2a27282:\tmovq\t%r13, %rsi",
        "2a27285:\tcallq\t0x2a191e0",
        "2a2728a:\tmovq\t0x300(%rsp), %r14",
        "2a27292:\tcmpq\t$0x3, %r14",              # Pending
        "2a272c0:\tmovdqu\t0x308(%rsp), %xmm0",    # error payload +0x08..+0x28
        "2a272d9:\tmovdqa\t%xmm0, 0x220(%rsp)",
        "2a27305:\tcmpl\t$0x2, %r14d",             # Err
        "2a27309:\tjne\t0x2a273d3",
        "2a2730f:\tmovdqa\t0x220(%rsp), %xmm0",
        "2a27328:\tmovdqu\t%xmm0, 0x137(%rsp)",
        "2a27335:\tmovb\t$0x27, %bpl",
        "2a27348:\tmovaps\t0x130(%rsp), %xmm0",
        "2a27360:\tmovups\t%xmm0, 0x301(%rsp)",    # store error +0x08 = payload
        "2a273aa:\tmovb\t%bpl, 0x300(%rsp)",
        "2a273ba:\tleaq\t0x300(%rsp), %rsi",
        "2a273c2:\tcallq\t*0x3abae68(%rip)",       # GOT 0x64e2230 -> 0x1705060
    ],
    # Block-read future: the height at +0x28, the blocking task, its join result.
    0x2A191E0: [
        "2a19234:\tmovq\t0x28(%rbx), %rax",
        "2a1934e:\tcallq\t0x2b3ddb0",
        "2a1936f:\tcallq\t0x2e4b3d0",
        "2a1937c:\tcmpq\t$0x4, %r12",
        "2a19386:\tmovq\t$0x3, (%r14)",
        "2a193ff:\tcmpl\t$0x3, %r12d",
        "2a19449:\tmovl\t$0x2, %r15d",
        "2a1944f:\tmovl\t$0x2, %r12d",
        "2a1948a:\tmovq\t0x10(%rsp), %r15",
        "2a1949d:\tmovq\t%r12, (%r14)",
        "2a194a0:\tmovq\t%r15, 0x8(%r14)",
        "2a194a4:\tmovq\t%r13, 0x10(%r14)",
    ],
    0x2B3DDB0: ["2b3de71:\tleaq\t0x390b698(%rip), %rsi"],  # task vtable 0x6449510
    # Blocking task: read at the height, None becomes reader error 0 with the height.
    0x2B2BE60: [
        "2b2c05c:\tmovq\t0x48(%rsp), %r12",
        "2b2c061:\tleaq\t0x391eb18(%rip), %rcx",   # Location 0x644ab80
        "2b2c075:\tmovq\t%r12, %rdx",
        "2b2c078:\tcallq\t0x2698f40",
        "2b2c085:\tcmpq\t$0x2, %r14",
        "2b2c08b:\tmovq\t$0x0, 0x8(%rsp)",
        "2b2c0fd:\tmovq\t%r14, 0x90(%rsp)",
        "2b2c105:\tmovq\t0x8(%rsp), %rax",
        "2b2c10a:\tmovq\t%rax, 0x98(%rsp)",
        "2b2c112:\tmovq\t%r12, 0xa0(%rsp)",
    ],
    # Block reader: read error, missing key and decoder rejection all give tag 2 (None).
    0x2698F40: [
        "2698f67:\tcallq\t0x26990d0",
        "2698f77:\tcallq\t0x2a0d810",
        "2698f84:\tnegq\t%rax",
        "2698f87:\tjno\t0x2699015",
        "269901a:\tmovq\t$0x2, (%rbx)",
        "2698f8d:\tcmpl\t$0x1, 0x18(%rsp)",
        "2698f92:\tjne\t0x2699036",
        "2699036:\tmovl\t$0x2, %ebp",
        "2698fc4:\tcallq\t0x26985d0",
        "2698fe9:\tcmpq\t$0x2, %rbp",
        "2698ff8:\tmovq\t$0x2, (%rbx)",
        "2699070:\tmovq\t%rbp, (%rbx)",
    ],
    # Message writer, store error 0x27: reader tags 0 and 1 use the reader Display.
    0x174C930: [
        "174c9ab:\tmovq\t0x8(%rsi), %rax",
        "174c9af:\tcmpq\t$0x1, %rax",
        "174c9b3:\tja\t0x174cae4",
        "174c9e7:\tleaq\t-0x26a0e(%rip), %rax",   # 0x1725fe0
    ],
    0x1725FE0: ["1725fe3:\tjmpq\t*0x4dbc09f(%rip)"],  # GOT 0x64e2088 -> 0x16940b0
    0x16940B0: [
        "16940bb:\tleaq\t-0x1218d32(%rip), %rcx",  # jump table 0x47b390
        "16940ea:\tleaq\t-0x1252fc5(%rip), %rdx",  # template 0x44112c
    ],
}


def disasm(start, stop):
    text = subprocess.run(["llvm-objdump", "-d", "--no-show-raw-insn", "--start-address=%#x" % start,
                           "--stop-address=%#x" % stop, str(x.BINARY)], capture_output=True, text=True,
                          check=True).stdout
    return [" ".join(line.split()) for line in text.splitlines()]


def main():
    image = x.load_image()
    relative = image.relative()
    checks = 0
    for start, end in FDES.items():
        assert image.exact_fde(start) == (start, end), hex(start)
        checks += 1
    for start, needles in NEEDLES.items():
        lines = disasm(start, FDES[start])
        for needle in needles:
            norm = " ".join(needle.split())
            assert any(line.startswith(norm) for line in lines), needle
            checks += 1
    assert relative[0x64E2230] == 0x1705060 and relative[0x64E2088] == 0x16940B0
    assert relative[0x6449510] == 0x2B2BE60
    assert image.location(0x6444FC8, relative) == ("evm_rpc/src/evm_store.rs", 369, 66)
    checks += 3

    def table(base, index):
        off = image.offset(base + 4 * index)
        return int.from_bytes(image.blob[off:off + 4], "little", signed=True) + base

    assert table(0x47B390, 0) == 0x16940CB and table(0x47B390, 1) == 0x16941A3
    off = image.offset(0x44112C)
    assert bytes(image.blob[off:off + 25]) == b"\x16invalid block height: \xc0\x00"
    checks += 2
    print("static checks: %d passed" % checks, flush=True)
    run = subprocess.run([sys.executable, "-B", str(HERE / "convert.py"), "--check"])
    if run.returncode or "--rust" not in sys.argv:
        return run.returncode
    env = dict(os.environ, CARGO_TARGET_DIR=str(ROOT / "work" / "target"))
    run = subprocess.run(["cargo", "+1.95.0", "test", "--offline", "--locked", "--test", "receipt_block_read_115"],
                         cwd=ROOT / "src" / "evm-rpc", env=env)
    if run.returncode:
        return run.returncode
    return subprocess.run([sys.executable, "-B", str(HERE / "rust_mutations.py")], cwd=ROOT).returncode


if __name__ == "__main__":
    sys.exit(main())
