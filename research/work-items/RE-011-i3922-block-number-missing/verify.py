#!/usr/bin/env python3
"""RE-011 #3922: re-derive what eth_getBlockByNumber and eth_getBlockReceipts reply on node #115
when no block can be read at the requested height, and for `pending`.

Static checks on the pinned bytes (llvm-objdump, tools/x86_115.py; nothing is executed):
- 0x2a0bf50 (block-at read) maps the selector through the table 0x6012b4 with no head comparison
  and returns tag 2 for pending without a read; an inner read error becomes tag 3 (store 0x27);
- eth_getBlockByNumber 0x2a24880 hands the selector and the head (0x2a06710) to 0x2a0b330, whose
  tag 3 goes through the converter 0x1705060 into its Err (3) and whose tag 2 is Ok(None) (2);
- the outer poll 0x2d058b0 turns Err (3) into response payload 4 and the response serializer
  0x260aba0 writes payload 4 as "error" and payload 2 as "result":null;
- eth_getBlockReceipts 0x2a238e0 resolves the BlockId itself (table 0x6014b4, hash lookup
  0x2698b20), reads Number(h) through 0x2a0bf50 and sends tag 3 through 0x1705060.
The converter's -32603 "invalid block height: N" is run in target code by
RE-011-i3922-receipt-block-read/convert.py, which this verifier also runs.
With --rust it runs the evm-rpc replay block_number_missing_115 and rust_mutations.py.

    python3 -B research/work-items/RE-011-i3922-block-number-missing/verify.py [--rust]
"""

import os
import pathlib
import re
import subprocess
import sys

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import x86_115 as x  # noqa: E402

FDES = {0x2A24880: 0x2A24BD8, 0x2A0B330: 0x2A0B969, 0x2A0BF50: 0x2A0C2CE, 0x2A238E0: 0x2A2487F,
        0x2D058B0: 0x2D062EC, 0x260ABA0: 0x260ADAE, 0x2A06710: 0x2A07039, 0x2698B20: 0x2698F31}
NEEDLES = {
    # eth_getBlockByNumber inner poll: permit, head, materializer.
    0x2A24880: [
        "2a248d9:\tcallq\t0x2a06530",
        "2a24a69:\tmovq\t0x3d8(%r15), %rdi",
        "2a24a70:\tcallq\t0x2a06710",
        "2a24a8b:\tmovq\t%rax, 0xb0(%rbx)",          # materializer state +0x18: the head
        "2a24a75:\tmovaps\t0x90(%rsp), %xmm0",
        "2a24a7d:\tmovups\t%xmm0, 0x98(%rbx)",       # state +0x00: the decoded selector
        "2a24ab9:\tleaq\t0x98(%rbx), %rsi",
        "2a24ac8:\tcallq\t0x2a0b330",
        "2a24af2:\tmovl\t$0x3c0, %edx",
    ],
    # Materializer: block-at read, tag 3 -> converter -> Err 3, tag 2 -> Ok(None) 2.
    0x2A0B330: [
        "2a0b3fa:\tcallq\t0x2a0bf50",
        "2a0b407:\tcmpq\t$0x4, %r15",
        "2a0b4a2:\tcmpl\t$0x3, %r15d",
        "2a0b506:\tcallq\t*0x3ad6d24(%rip)",         # GOT 0x64e2230 -> 0x1705060
        "2a0b50c:\tmovq\t$0x3, 0x840(%rsp)",
        "2a0b59a:\tcmpq\t$0x2, %r15",
        "2a0b5a0:\tmovq\t$0x2, 0x840(%rsp)",
        "2a0b784:\tcallq\t*0x3ad6ace(%rip)",         # projector 0x1720370 (healthy block)
    ],
    # Block-at read: selector table, no head comparison, the height into the inner future.
    0x2A0BF50: [
        "2a0bf82:\tmovq\t(%rbx), %rcx",
        "2a0bf85:\tmovq\t0x8(%rbx), %rax",
        "2a0bf89:\tmovq\t0x18(%rbx), %rdi",
        "2a0bfb3:\tjmpq\t*%rcx",
        "2a0bfb5:\txorl\t%edi, %edi",
        "2a0c006:\tmovq\t%rax, %rdi",
        "2a0c05b:\tmovq\t%rdi, 0x48(%rbx)",          # inner future +0x28: the height
        "2a0c08e:\tcallq\t0x2a191e0",
        "2a0c093:\tmovq\t0xf8(%rsp), %r12",
        "2a0c156:\tcmpl\t$0x2, %r12d",               # inner Err (reader None at the height)
        "2a0c15c:\tmovl\t$0x3, %r12d",               # -> output tag 3
        "2a0c176:\tmovb\t$0x27, %r9b",               # store error 0x27
        "2a0c265:\tmovl\t$0x2, %r12d",               # pending: output tag 2, no read
        "2a0c26b:\tjmp\t0x2a0c1e6",
        "2a0c1e6:\tmovq\t%r12, (%r14)",
        "2a0c1ed:\tmovb\t%r9b, 0x10(%r14)",
    ],
    # Outer poll: Err (3) becomes response payload 4.
    0x2D058B0: [
        "2d05d2b:\tmovl\t$0x4, %r12d",
        "2d05d31:\tcmpl\t$0x3, %r14d",
        "2d05d52:\tmovq\t%r14, %r12",
        "2d05e22:\tmovq\t%r12, 0x510(%rsp)",
        "2d05ec0:\tcallq\t0x22d0ca0",
    ],
    # Response serializer: payload 4 -> error writer, 2 -> null, else the block writer.
    0x260ABA0: [
        "260acad:\tcmpl\t$0x4, (%r14)",
        "260acbf:\tcallq\t0x260cb30",
        "260ad00:\tleaq\t-0x20186f4(%rip), %rdx",     # 0x5f2613 "result"
        "260ad46:\tcmpq\t$0x2, %rax",
        "260ad4c:\tleaq\t-0x21b0e0b(%rip), %rsi",     # 0x459f48 "null"
        "260ad6d:\tcallq\t0x299e250",
    ],
    # eth_getBlockReceipts: BlockId resolution, Number(h) read, tag 3 -> converter.
    0x2A238E0: [
        "2a23b5e:\tmovq\t0x3d8(%r12), %rdi",
        "2a23b66:\tcallq\t0x2a06710",
        "2a23c3b:\ttestl\t%edx, %edx",
        "2a23c5e:\txorl\t%r14d, %r14d",
        "2a23cc0:\tcallq\t0x2698b20",
        "2a23cc5:\tcmpq\t$0x1, %rax",
        "2a23cc9:\tjne\t0x2a23f51",
        "2a23d1d:\tmovq\t$0x5, 0xe8(%rbx)",
        "2a23d28:\tmovq\t%r14, 0xf0(%rbx)",
        "2a23d76:\tcallq\t0x2a0bf50",
        "2a23e35:\tcmpl\t$0x3, %r15d",
        "2a23ea8:\tcallq\t*0x3abe382(%rip)",         # GOT 0x64e2230 -> 0x1705060
        "2a23f4b:\tcmpq\t$0x2, %r15",
        "2a23f51:\tmovabsq\t$-0x8000000000000000, %rax",   # Ok(None): Vec niche
    ],
}
# (table, index) -> target
TABLES = {
    (0x6012B4, 0): 0x2A0BFB7, (0x6012B4, 1): 0x2A0BFB7, (0x6012B4, 2): 0x2A0BFB7,
    (0x6012B4, 3): 0x2A0BFB5, (0x6012B4, 4): 0x2A0C265, (0x6012B4, 5): 0x2A0C006,
    (0x6014B4, 0): 0x2A23CD7, (0x6014B4, 1): 0x2A23CD7, (0x6014B4, 2): 0x2A23CD7,
    (0x6014B4, 3): 0x2A23C5E, (0x6014B4, 4): 0x2A23F51, (0x6014B4, 5): 0x2A23CD4,
}
STRINGS = {0x5F2613: b"result", 0x5F2619: b"error", 0x459F48: b"null"}


def disasm(start, stop):
    text = subprocess.run(["llvm-objdump", "-d", "--no-show-raw-insn", "--start-address=%#x" % start,
                           "--stop-address=%#x" % stop, str(x.BINARY)], capture_output=True, text=True,
                          check=True).stdout
    return [" ".join(line.split()) for line in text.splitlines()]


def has(lines, needle):
    norm = " ".join(needle.split())
    return any(line.startswith(norm) for line in lines)


def main():
    image = x.load_image()
    relative = image.relative()
    checks = 0
    for start, end in FDES.items():
        assert image.exact_fde(start) == (start, end), hex(start)
        checks += 1
    listings = {start: disasm(start, end) for start, end in FDES.items()}
    for start, needles in NEEDLES.items():
        for needle in needles:
            assert has(listings[start], needle), needle
            checks += 1

    def table(base, index):
        off = image.offset(base + 4 * index)
        return int.from_bytes(image.blob[off:off + 4], "little", signed=True) + base

    for (base, index), target in TABLES.items():
        assert table(base, index) == target, (hex(base), index)
        checks += 1
    for addr, text in STRINGS.items():
        off = image.offset(addr)
        assert bytes(image.blob[off:off + len(text)]) == text, hex(addr)
        checks += 1
    assert relative[0x64E2230] == 0x1705060 and relative[0x64E2258] == 0x1720370
    assert image.location(0x6445690, relative) == ("evm_rpc/src/evm_rpc.rs", 332, 38)
    checks += 2
    # No head comparison: between the selector dispatch and the inner poll, 0x2a0bf50 never
    # compares the height register with the head word +0x18.
    window = [line for line in listings[0x2A0BF50]
              if re.match(r"[0-9a-f]{7}:", line) and 0x2A0BF7E <= int(line.split(":")[0], 16) < 0x2A0C08E]
    assert window and not any(line.split()[1].startswith(("cmp", "sub")) and "%rdi" in line for line in window)
    checks += 1

    # Negative controls: each altered claim must be rejected by the same checks.
    controls = [
        ("pending entry reads", table(0x6012B4, 4) == table(0x6012B4, 5)),
        ("earliest uses the head", table(0x6012B4, 3) == table(0x6012B4, 0)),
        ("Err arm compares 2", has(listings[0x2A0B330], "2a0b4a2:\tcmpl\t$0x2, %r15d")),
        ("payload 3 is the error", has(listings[0x260ABA0], "260acad:\tcmpl\t$0x3, (%r14)")),
        ("receipts unknown hash reads", has(listings[0x2A238E0], "2a23cc9:\tjne\t0x2a23cd7")),
        ("receipts pending reads", table(0x6014B4, 4) == table(0x6014B4, 0)),
    ]
    for name, holds in controls:
        assert not holds, name
        checks += 1
    print("static checks: %d passed (%d negative controls rejected)" % (checks, len(controls)), flush=True)

    run = subprocess.run([sys.executable, "-B",
                          str(ROOT / "research/work-items/RE-011-i3922-receipt-block-read/convert.py"), "--check"])
    if run.returncode or "--rust" not in sys.argv:
        return run.returncode
    env = dict(os.environ, CARGO_TARGET_DIR=str(ROOT / "work" / "target"))
    run = subprocess.run(["cargo", "+1.95.0", "test", "--offline", "--locked", "--test", "block_number_missing_115"],
                         cwd=ROOT / "src" / "evm-rpc", env=env)
    if run.returncode:
        return run.returncode
    return subprocess.run([sys.executable, "-B", str(HERE / "rust_mutations.py")], cwd=ROOT).returncode


if __name__ == "__main__":
    sys.exit(main())
