#!/usr/bin/env python3
"""RE-011 #3922: re-derive what the four #115 by-hash block handlers reply for an unknown hash and
for a known hash whose block cannot be read.

Static checks on the pinned bytes (llvm-objdump, tools/x86_115.py; nothing is executed):
- eth_getBlockByHash 0x2a23350, eth_getSystemTxsByBlockHash 0x2a28300,
  eth_getBlockTransactionCountByHash 0x2a28c80 and eth_getTransactionByBlockHashAndIndex 0x2a29760
  read the head (0x2a06710), look the hash up through 0x2698b20 and compare its rax with 1;
- any other value jumps to an arm that builds the same result as the by-number pending arm
  (result tag 2, Vec niche + Ok 3, byte 0x28 + zero payload, (2, 0));
- Some(n) stores selector tag 5 (Number) with n from rdx and awaits the same function as the
  by-number method (0x2a0b330, 0x2a0b970, 0x2a0c2d0, 0x2a0c920), each of which awaits 0x2a0bf50;
- 0x2698b20 returns rax from rbx through one retq, and rbx is 0 or 1 there;
- each by-hash outer poll creates its handler from its vtable (+0x18) and calls the same
  MethodResponse function as its by-number twin; the block pair also maps result 3 to payload 4.
The by-number replies are re-derived by RE-011-i3922-block-number-siblings/verify.py (which runs
RE-011-i3922-block-number-missing/verify.py); this verifier runs it first.
With --rust it runs the evm-rpc replay block_hash_missing_115 and rust_mutations.py.

    python3 -B research/work-items/RE-011-i3922-block-hash-missing/verify.py [--rust]
"""

import os
import pathlib
import subprocess
import sys

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import x86_115 as x  # noqa: E402

FDES = {0x2A23350: 0x2A238DA, 0x2A28300: 0x2A288DD, 0x2A28C80: 0x2A29310, 0x2A29760: 0x2A29D22,
        0x2698B20: 0x2698F31, 0x2A0C920: 0x2A0CED9,
        0x2D04540: 0x2D04FF8, 0x2D058B0: 0x2D062EC, 0x2D03C50: 0x2D04531, 0x2D0A2E0: 0x2D0AB86,
        0x2D0DFD0: 0x2D0E8AB, 0x2D05000: 0x2D058A6, 0x2D0AB90: 0x2D0B587, 0x2D07E10: 0x2D087D6}
NEEDLES = {
    # eth_getBlockByHash: head, lookup, None -> result 2, Some(n) -> Number(n) -> 0x2a0b330.
    0x2A23350: [
        "2a235c7:\tmovq\t0x3d8(%r15), %rdi",
        "2a235ce:\tcallq\t0x2a06710",
        "2a236b5:\tcallq\t0x2698b20",
        "2a236ba:\tmovl\t$0x2, %r12d",
        "2a236c0:\tcmpq\t$0x1, %rax",
        "2a236c4:\tjne\t0x2a2378d",
        "2a236ca:\tmovq\t$0x5, 0xb8(%rbx)",
        "2a236d5:\tmovq\t%rdx, 0xc0(%rbx)",
        "2a2371b:\tleaq\t0xb8(%rbx), %rsi",
        "2a2372a:\tcallq\t0x2a0b330",
        "2a2372f:\tmovq\t0xf0(%rsp), %r12",            # result tag of the materializer
        "2a237b6:\tmovq\t%r12, 0x4b8(%rsp)",           # becomes the handler's result tag
    ],
    # eth_getSystemTxsByBlockHash: None -> Vec niche with Ok 3; Some(n) -> 0x2a0b970.
    0x2A28300: [
        "2a28566:\tmovq\t0x3d8(%r12), %rdi",
        "2a2856e:\tcallq\t0x2a06710",
        "2a2859d:\tleaq\t0xa8(%rbx), %r15",
        "2a28659:\tcallq\t0x2698b20",
        "2a2865e:\tcmpq\t$0x1, %rax",
        "2a28662:\tjne\t0x2a286fc",
        "2a28681:\tmovq\t$0x5, 0xa8(%rbx)",
        "2a2868c:\tmovq\t%rdx, 0xb0(%rbx)",
        "2a286d7:\tmovq\t%r15, %rsi",
        "2a286da:\tcallq\t0x2a0b970",
        "2a286fc:\tmovabsq\t$-0x8000000000000000, %r13",
        "2a28706:\tmovl\t$0x3, %r12d",
        "2a2878f:\tmovq\t%r12, 0xe8(%rsp)",
        "2a28797:\tmovq\t%r13, 0xf0(%rsp)",
    ],
    # eth_getBlockTransactionCountByHash: None -> byte 0x28 with zero payload; Some(n) -> 0x2a0c2d0;
    # any byte but 0x28 is a store error for the converter.
    0x2A28C80: [
        "2a28ec9:\tmovq\t0x3d8(%r15), %rdi",
        "2a28ed0:\tcallq\t0x2a06710",
        "2a28f9f:\tcallq\t0x2698b20",
        "2a28fa4:\tcmpq\t$0x1, %rax",
        "2a28fa8:\tjne\t0x2a29042",
        "2a28fc7:\tmovq\t$0x5, 0xc8(%rbx)",
        "2a28fd2:\tmovq\t%rdx, 0xd0(%rbx)",
        "2a2900d:\tleaq\t0xc8(%rbx), %rsi",
        "2a2901c:\tcallq\t0x2a0c2d0",
        "2a29042:\tmovb\t$0x28, %r12b",
        "2a29045:\txorl\t%r13d, %r13d",
        "2a2913d:\tcmpb\t$0x28, %r12b",
        "2a2916b:\tmovq\t$0x3, 0xf8(%rsp)",           # Ok
        "2a29202:\tcallq\t*0x3ab9028(%rip)",           # GOT 0x64e2230 -> 0x1705060
    ],
    # eth_getTransactionByBlockHashAndIndex: None -> (2, 0); Some(n) -> 0x2a0c920.
    0x2A29760: [
        "2a299d1:\tmovq\t0x3d8(%r15), %rdi",
        "2a299d8:\tcallq\t0x2a06710",
        "2a29a00:\tleaq\t0xb0(%rbx), %r15",
        "2a29ad1:\tcallq\t0x2698b20",
        "2a29ad6:\tcmpq\t$0x1, %rax",
        "2a29ada:\tjne\t0x2a29b92",
        "2a29afb:\tmovq\t$0x5, 0xb0(%rbx)",
        "2a29b06:\tmovq\t%rdx, 0xb8(%rbx)",
        "2a29b54:\tmovq\t%r15, %rsi",
        "2a29b57:\tcallq\t0x2a0c920",
        "2a29b92:\tmovl\t$0x2, %r12d",
        "2a29b98:\txorl\t%r13d, %r13d",
        "2a29c0e:\tmovq\t%r12, 0x310(%rsp)",
        "2a29c16:\tmovq\t%r13, 0x318(%rsp)",
    ],
    # 0x2a0c920's pending arm writes the same (2, 0); its Err arm (3, 0).
    0x2A0C920: [
        "2a0caf4:\tmovq\t$0x0, 0x878(%rsp)",
        "2a0cb00:\tmovq\t$0x3, 0x870(%rsp)",
        "2a0cb94:\tmovq\t$0x0, 0x878(%rsp)",
        "2a0cba0:\tmovq\t$0x2, 0x870(%rsp)",
    ],
    # 0x2698b20: Option<u64> in rax:rdx; 1 only after a decoded value, 0 on the other exits.
    0x2698B20: [
        "2698c6a:\tcmpl\t$0x1, 0x58(%rsp)",
        "2698c6f:\tjne\t0x2698e8a",
        "2698cd5:\tjae\t0x2698e8a",
        "2698ce0:\txorl\t%ebx, %ebx",
        "2698ce2:\tjmp\t0x2698e80",
        "2698d68:\tcmpb\t$0x9, 0x50(%rsp)",
        "2698d6f:\tmovq\t0x58(%rsp), %r14",
        "2698d7d:\tmovl\t$0x1, %ebx",
        "2698d82:\tjmp\t0x2698e8c",
        "2698e76:\tje\t0x2698e8a",
        "2698e78:\txorl\t%ebx, %ebx",
        "2698e88:\tjmp\t0x2698e8c",
        "2698e8a:\txorl\t%ebx, %ebx",
        "2698e8c:\tmovq\t%rbx, %rax",
        "2698e8f:\tmovq\t%r14, %rdx",
        "2698ea2:\tretq",
    ],
    # Outer polls of eth_getBlockByHash and eth_getBlockByNumber: result 3 -> payload 4.
    0x2D04540: [
        "2d04924:\tleaq\t0x3740cd5(%rip), %rax",
        "2d0493d:\tcallq\t*0x18(%rax)",
        "2d04a48:\tmovl\t$0x4, %r15d",
        "2d04a4e:\tcmpl\t$0x3, %r14d",
        "2d04a52:\tje\t0x2d04a72",
        "2d04a6f:\tmovq\t%r14, %r15",
        "2d04b4a:\tmovq\t%r15, 0x560(%rsp)",
        "2d04be8:\tcallq\t0x22d0ca0",
    ],
    0x2D058B0: ["2d05c0c:\tleaq\t0x373fa5d(%rip), %rax", "2d05d2b:\tmovl\t$0x4, %r12d",
                "2d05d31:\tcmpl\t$0x3, %r14d", "2d05ec0:\tcallq\t0x22d0ca0"],
    # Count, system transactions and transaction-by-index pairs share their response function.
    0x2D03C50: ["2d03f57:\tleaq\t0x374182a(%rip), %rax", "2d03f6d:\tcallq\t*0x18(%rax)", "2d0415c:\tcallq\t0x22d3e70"],
    0x2D0A2E0: ["2d0a582:\tleaq\t0x373b237(%rip), %rax", "2d0a59d:\tcallq\t*0x18(%rax)", "2d0a786:\tcallq\t0x22d3e70"],
    0x2D0DFD0: ["2d0e2d3:\tleaq\t0x373743e(%rip), %rax", "2d0e2e9:\tcallq\t*0x18(%rax)", "2d0e4f7:\tcallq\t0x22d84e0"],
    0x2D05000: ["2d05299:\tleaq\t0x37404b0(%rip), %rax", "2d052b3:\tcallq\t*0x18(%rax)", "2d054c7:\tcallq\t0x22d84e0"],
    0x2D0AB90: ["2d0ade3:\tcallq\t0x2d0fc60", "2d0ae17:\tcallq\t0x2d10750",
                "2d0aefd:\tleaq\t0x373a8f4(%rip), %rax", "2d0af16:\tcallq\t*0x18(%rax)", "2d0b164:\tcallq\t0x22d5be0"],
    0x2D07E10: ["2d0812a:\tleaq\t0x373d6ff(%rip), %rax", "2d08143:\tcallq\t*0x18(%rax)", "2d08393:\tcallq\t0x22d5be0"],
}
# vtable +0x18 -> handler poll (lea targets above: 0x6445600, 0x6445670, 0x6445788, 0x64457c0,
# 0x6445718, 0x6445750, 0x64457f8, 0x6445830)
VTABLES = {0x6445618: 0x2A23350, 0x6445688: 0x2A24880, 0x64457A0: 0x2A28C80, 0x64457D8: 0x2A29310,
           0x6445730: 0x2A28300, 0x6445768: 0x2A288E0, 0x6445810: 0x2A29760, 0x6445848: 0x2A29D30}


def disasm(start, stop):
    text = subprocess.run(["llvm-objdump", "-d", "--no-show-raw-insn", "--start-address=%#x" % start,
                           "--stop-address=%#x" % stop, str(x.BINARY)], capture_output=True, text=True,
                          check=True).stdout
    return [" ".join(line.split()) for line in text.splitlines()]


def has(lines, needle):
    norm = " ".join(needle.split())
    return any(line.startswith(norm) for line in lines)


def main():
    run = subprocess.run([sys.executable, "-B", str(HERE.parent / "RE-011-i3922-block-number-siblings" / "verify.py")])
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
    for slot, handler in VTABLES.items():
        assert relative[slot] == handler, hex(slot)
        checks += 1
    assert relative[0x64E2230] == 0x1705060
    checks += 1
    # Each by-hash handler looks the hash up once and awaits its store function once.
    for start, inner in ((0x2A23350, "0x2a0b330"), (0x2A28300, "0x2a0b970"), (0x2A28C80, "0x2a0c2d0"),
                         (0x2A29760, "0x2a0c920")):
        assert sum("callq 0x2698b20" in line for line in listings[start]) == 1, hex(start)
        assert sum(("callq %s" % inner) in line for line in listings[start]) == 1, hex(start)
        checks += 2
    # 0x2698b20 has one return; between the last writes of rbx and it, rbx is only 0 or 1.
    lookup = listings[0x2698B20]
    assert sum(line.split()[1:2] == ["retq"] for line in lookup if len(line.split()) > 1) == 1
    jumps = [line.split(":")[0] for line in lookup if line.endswith("<.text+0x127fb8c>")]
    assert jumps == ["2698d82", "2698e88"], jumps
    tail = [line for line in lookup if "2698e78" <= line.split(":")[0] < "2698e8c"]
    assert [line for line in tail if "%ebx" in line or "%rbx" in line] == [
        "2698e78: xorl %ebx, %ebx", "2698e8a: xorl %ebx, %ebx"], tail
    entries = [line.split(":")[0] for line in lookup if line.endswith("<.text+0x127fb80>")]
    assert entries == ["2698ce2"], entries
    checks += 4
    controls = [
        ("block-by-hash None is Err", has(listings[0x2A23350], "2a236ba:\tmovl\t$0x3, %r12d")),
        ("lookup compares 0", has(listings[0x2A23350], "2a236c0:\tcmpq\t$0x0, %rax")),
        ("known hash read as pending", has(listings[0x2A23350], "2a236ca:\tmovq\t$0x4, 0xb8(%rbx)")),
        ("count-by-hash None is a store error", has(listings[0x2A28C80], "2a29042:\tmovb\t$0x27, %r12b")),
        ("block pair differs in response fn", has(listings[0x2D04540], "2d04be8:\tcallq\t0x22d3e70")),
        ("index decoded after the handler", has(listings[0x2D0AB90], "2d0af16:\tcallq\t0x2d10750")),
    ]
    for name, holds in controls:
        assert not holds, name
        checks += 1
    print("by-hash static checks: %d passed (%d negative controls rejected)" % (checks, len(controls)), flush=True)
    if "--rust" not in sys.argv:
        return 0
    env = dict(os.environ, CARGO_TARGET_DIR=str(ROOT / "work" / "target"))
    run = subprocess.run(["cargo", "+1.95.0", "test", "--offline", "--locked", "--test", "block_hash_missing_115"],
                         cwd=ROOT / "src" / "evm-rpc", env=env)
    if run.returncode:
        return run.returncode
    return subprocess.run([sys.executable, "-B", str(HERE / "rust_mutations.py")], cwd=ROOT).returncode


if __name__ == "__main__":
    sys.exit(main())
