#!/usr/bin/env python3
"""RE-011 #3922: re-derive what the three other by-number handlers of node #115 reply when no
block can be read at the requested height, and for `pending`.

Static checks on the pinned bytes (llvm-objdump, tools/x86_115.py; nothing is executed):
- eth_getBlockTransactionCountByNumber 0x2a29310 reads the head (0x2a06710) and awaits
  0x2a0c2d0, which awaits the block-at read 0x2a0bf50 and passes its store error up; the handler
  converts it through 0x1705060;
- eth_getSystemTxsByBlockNumber 0x2a288e0 awaits 0x2a0b970 and eth_getTransactionByBlockNumberAndIndex
  0x2a29d30 awaits 0x2a0c920; both of these convert tag 3 of 0x2a0bf50 through 0x1705060 and turn
  tag 2 (pending) into Ok(None);
- the outer poll 0x2d07e10 decodes the number (0x2d10a60) and the index (0x2d10750) before it
  creates the handler (0x2d08143).
The selector handling of 0x2a0bf50 and the converter vectors are re-derived by
RE-011-i3922-block-number-missing/verify.py, which this verifier runs first.
With --rust it runs the evm-rpc replay block_number_siblings_115 and rust_mutations.py.

    python3 -B research/work-items/RE-011-i3922-block-number-siblings/verify.py [--rust]
"""

import os
import pathlib
import subprocess
import sys

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import x86_115 as x  # noqa: E402

FDES = {0x2A29310: 0x2A29754, 0x2A288E0: 0x2A28C72, 0x2A29D30: 0x2A2A0D3, 0x2A0B970: 0x2A0BF44,
        0x2A0C2D0: 0x2A0C919, 0x2A0C920: 0x2A0CED9, 0x2D07E10: 0x2D087D6}
NEEDLES = {
    # eth_getBlockTransactionCountByNumber: head, inner await, StoreErr -> converter.
    0x2A29310: [
        "2a294d5:\tmovq\t0x3d8(%r15), %rdi",
        "2a294dc:\tcallq\t0x2a06710",
        "2a2954b:\tcallq\t0x2a0c2d0",
        "2a29554:\tcmpb\t$0x29, %bpl",                 # Pending
        "2a295d4:\tcmpb\t$0x28, %bpl",                 # Ok
        "2a29618:\tmovb\t%bpl, (%rsp)",                # any other byte: the store error
        "2a29672:\tmovq\t%rsp, %rsi",
        "2a29675:\tcallq\t*0x3ab8bb5(%rip)",           # GOT 0x64e2230 -> 0x1705060
    ],
    # 0x2a0c2d0: block-at read; tag 3 keeps the store error, tag 2 is Ok(None).
    0x2A0C2D0: [
        "2a0c37e:\tcallq\t0x2a0bf50",
        "2a0c38b:\tcmpq\t$0x4, %r13",
        "2a0c391:\tmovb\t$0x29, (%r14)",
        "2a0c447:\tcmpl\t$0x3, %r13d",
        "2a0c540:\tcmpq\t$0x2, %r13",
        "2a0c546:\tmovb\t$0x28, %bpl",
        "2a0c549:\txorl\t%r15d, %r15d",
    ],
    # eth_getSystemTxsByBlockNumber: head, inner await.
    0x2A288E0: [
        "2a28aaf:\tmovq\t0x3d8(%r15), %rdi",
        "2a28ab6:\tcallq\t0x2a06710",
        "2a28b2e:\tcallq\t0x2a0b970",
        "2a28b33:\tcmpl\t$0x4, 0x20(%rsp)",
    ],
    # 0x2a0b970: tag 3 -> converter (Err), tag 2 -> Ok(None) through the Vec niche.
    0x2A0B970: [
        "2a0ba32:\tcallq\t0x2a0bf50",
        "2a0ba3f:\tcmpq\t$0x4, %r15",
        "2a0bae4:\tcmpl\t$0x3, %r15d",
        "2a0bb3e:\tleaq\t0x8(%rsp), %rdi",
        "2a0bb4b:\tcallq\t*0x3ad66df(%rip)",           # GOT 0x64e2230 -> 0x1705060
        "2a0bb51:\tjmp\t0x2a0bdf0",                    # skips the Ok tag
        "2a0bbdd:\tcmpq\t$0x2, %r15",
        "2a0bbe3:\tmovabsq\t$-0x8000000000000000, %rax",
        "2a0bde7:\tmovq\t$0x3, 0x8(%rsp)",             # Ok
    ],
    # eth_getTransactionByBlockNumberAndIndex: head, inner await.
    0x2A29D30: [
        "2a29f2c:\tmovq\t0x3d8(%r15), %rdi",
        "2a29f33:\tcallq\t0x2a06710",
        "2a29fa9:\tcallq\t0x2a0c920",
    ],
    # 0x2a0c920: tag 3 -> converter, result 3; tag 2 -> result 2.
    0x2A0C920: [
        "2a0c9d6:\tcallq\t0x2a0bf50",
        "2a0c9e3:\tcmpq\t$0x4, %r15",
        "2a0ca86:\tcmpl\t$0x3, %r15d",
        "2a0caee:\tcallq\t*0x3ad573c(%rip)",           # GOT 0x64e2230 -> 0x1705060
        "2a0cb00:\tmovq\t$0x3, 0x870(%rsp)",
        "2a0cb8e:\tcmpq\t$0x2, %r15",
        "2a0cba0:\tmovq\t$0x2, 0x870(%rsp)",
    ],
    # Outer poll of eth_getTransactionByBlockNumberAndIndex: both parameters before the handler.
    0x2D07E10: [
        "2d08062:\tcallq\t0x2d10a60",
        "2d0808b:\tcallq\t0x2d10750",
        "2d08143:\tcallq\t*0x18(%rax)",
    ],
}


def disasm(start, stop):
    text = subprocess.run(["llvm-objdump", "-d", "--no-show-raw-insn", "--start-address=%#x" % start,
                           "--stop-address=%#x" % stop, str(x.BINARY)], capture_output=True, text=True,
                          check=True).stdout
    return [" ".join(line.split()) for line in text.splitlines()]


def has(lines, needle):
    norm = " ".join(needle.split())
    return any(line.startswith(norm) for line in lines)


def main():
    run = subprocess.run([sys.executable, "-B", str(HERE.parent / "RE-011-i3922-block-number-missing" / "verify.py")])
    if run.returncode:
        return run.returncode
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
    assert relative[0x64E2230] == 0x1705060
    checks += 1
    # Each intermediate calls 0x2a0bf50 exactly once.
    for start in (0x2A0B970, 0x2A0C2D0, 0x2A0C920):
        assert sum("callq 0x2a0bf50" in line for line in listings[start]) == 1, hex(start)
        checks += 1
    controls = [
        ("count handler keeps Ok on 0x27", has(listings[0x2A29310], "2a295d4:\tcmpb\t$0x27, %bpl")),
        ("system txs Err arm compares 2", has(listings[0x2A0B970], "2a0bae4:\tcmpl\t$0x2, %r15d")),
        ("tx-by-index pending is Err", has(listings[0x2A0C920], "2a0cba0:\tmovq\t$0x3, 0x870(%rsp)")),
        ("index decoded after the handler", has(listings[0x2D07E10], "2d08143:\tcallq\t0x2d10750")),
    ]
    for name, holds in controls:
        assert not holds, name
        checks += 1
    print("sibling static checks: %d passed (%d negative controls rejected)" % (checks, len(controls)), flush=True)
    if "--rust" not in sys.argv:
        return 0
    env = dict(os.environ, CARGO_TARGET_DIR=str(ROOT / "work" / "target"))
    run = subprocess.run(["cargo", "+1.95.0", "test", "--offline", "--locked", "--test", "block_number_siblings_115"],
                         cwd=ROOT / "src" / "evm-rpc", env=env)
    if run.returncode:
        return run.returncode
    return subprocess.run([sys.executable, "-B", str(HERE / "rust_mutations.py")], cwd=ROOT).returncode


if __name__ == "__main__":
    sys.exit(main())
