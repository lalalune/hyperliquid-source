#!/usr/bin/env python3
"""RE-011 #3922: re-derive the receipt log facts from the pinned node #115 bytes.

Static checks (FDE extents, the RELATIVE slot and call edges from both receipt methods to the
assembler, builder, log map and writer, the utils.rs overflow Location, the closure the builder
hands to the log map, and the log map's field stores), then the interpreted vectors with their
mutation controls (receipt.py --check), and the share of the assembler's and the log map's
instructions the vectors execute. Nothing is executed.

    python3 -B research/work-items/RE-011-i3922-receipt-logs/verify.py
"""

import pathlib
import struct
import subprocess
import sys

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
sys.path.insert(0, str(HERE))
import x86_115 as x  # noqa: E402

FDES = {  # .eh_frame FDE start -> end
    0x171F7E0: 0x171FB30,  # receipt assembler (reth-rpc-eth-types fork)
    0x16C1830: 0x16C33E5,  # receipt builder
    0x17177D0: 0x1717AEB,  # receipt log map (Vec<0x50 log> -> Vec<0xd8 Log>)
    0x299DB20: 0x299DEF3,  # receipt writer
    0x2A26D40: 0x2A28300,  # eth_getTransactionReceipt poll
    0x294CFC0: 0x294D432,  # eth_getBlockReceipts per-transaction mapper
}
SLOT_CALLS = {0x2A27CF5: 0x64E2248, 0x294D1DD: 0x64E2248}  # call *slot
CALLS = {  # direct call site -> target
    0x171FA7A: 0x16C1830,  # assembler -> builder
    0x16C2EA9: 0x17177D0,  # builder -> log map
    0x260A93C: 0x299DB20,  # eth_getTransactionReceipt reply -> receipt writer
    0x260B778: 0x299DB20,  # eth_getBlockReceipts reply -> receipt writer
    0x260B7D0: 0x299DB20,
    0x299DCF7: 0x298A370,  # receipt writer -> inner receipt (status, cumulativeGasUsed, logs, logsBloom)
}
# builder 0x16c1830 -> log map 0x17177d0: the six closure words at rsp+0x2c0 (third argument)
# point at the counter and the five metadata copies; the log map reads them in this order.
CLOSURE = [
    "leaq\t0x210(%rsp), %rax",   # w1 -> transaction hash copy (from 0x520, input +0x20)
    "leaq\t0x230(%rsp), %rcx",   # w2 -> transaction index
    "movq\t%r15, 0x230(%rsp)",
    "leaq\t0x238(%rsp), %rdx",   # w3 -> block hash copy (from 0x500, input +0x48)
    "leaq\t0x258(%rsp), %rsi",   # w4 -> block number (from 0x570, input +0x68)
    "leaq\t0x260(%rsp), %rdi",   # w5 -> block timestamp (from 0x578, input +0x70)
    "movq\t%r9, 0x440(%rsp)",    # w0 -> log index counter
    "leaq\t0x440(%rsp), %r8",
    "movq\t%r8, 0x2c0(%rsp)",
    "movq\t%rax, 0x2c8(%rsp)",
    "movq\t%rcx, 0x2d0(%rsp)",
    "movq\t%rdx, 0x2d8(%rsp)",
    "movq\t%rsi, 0x2e0(%rsp)",
    "movq\t%rdi, 0x2e8(%rsp)",
    "leaq\t0x2c0(%rsp), %rdx",
]
BYTES = {
    0x16C188B: "0f 29 84 24 20 05 00 00",   # movaps %xmm0, 0x520(%rsp): input +0x20..+0x30
    0x16C1893: "4c 8b 7e 40",               # movq 0x40(%rsi), %r15
    0x16C189B: "0f 29 84 24 00 05 00 00",   # movaps %xmm0, 0x500(%rsp): input +0x48..+0x58
    0x16C18AF: "0f 10 46 68",               # movups 0x68(%rsi), %xmm0: number and timestamp
    0x16C18B3: "0f 29 84 24 70 05 00 00",   # movaps %xmm0, 0x570(%rsp)
    0x16C18FA: "4c 8b 8e c8 00 00 00",      # movq 0xc8(%rsi), %r9: first log index
    0x16C2E3F: "66 0f 6f 84 24 70 05 00 00",  # movdqa 0x570(%rsp), %xmm0
    0x16C2E48: "f3 0f 7f 84 24 58 02 00 00",  # movdqu %xmm0, 0x258(%rsp): 0x258 number, 0x260 timestamp
    0x16C2E51: "4c 89 8c 24 40 04 00 00",   # movq %r9, 0x440(%rsp)
    0x171F960: "49 03 44 35 10",            # addq 0x10(%r13,%rsi), %rax: earlier log counts
    0x171F965: "0f 82 29 01 00 00",         # jb 0x171fa94: overflow panic
    0x171FA94: "48 8d 3d 9d f0 ce 04",      # leaq 0x640eb38: Location utils.rs:19:13
    0x171F9FB: "48 89 b4 24 e0 00 00 00",   # gas used -> input +0xc0
    0x171FA03: "48 89 84 24 e8 00 00 00",   # first log index -> input +0xc8
    0x1717945: "49 ff c6 4d 0f 44 f5",      # inc %r14; cmove %r13, %r14 (saturating counter)
    0x171798B: "48 c7 00 01 00 00 00 4c 89 70 08",        # blockNumber Some(*w4)
    0x1717996: "48 c7 40 10 01 00 00 00 48 89 68 18",     # blockTimestamp Some(*w5)
    0x17179A2: "48 c7 40 20 01 00 00 00 48 89 58 28",     # transactionIndex Some(*w2)
    0x17179AE: "48 c7 40 30 01 00 00 00 4c 89 78 38",     # logIndex Some(counter)
    0x17179F9: "c6 80 90 00 00 00 01",      # blockHash tag
    0x1717A1E: "c6 80 b1 00 00 00 01",      # transactionHash tag
    0x1717A43: "c6 80 d2 00 00 00 00",      # removed false
    0x16C1922: "66 0f 74 05 06 3e d9 fe",   # pcmpeqb 0x455730: tx +0x00..+0x10 == 03 00..00
    0x455730: "03" + " 00" * 15,
    0x16C1957: "75 7a",                     # jne 0x16c19d3: no blob gas
    0x16C1959: "49 8b b6 c0 00 00 00",      # blob hash count at tx +0xc0
    0x16C1963: "48 c1 e8 2f 0f 85 1f 1a 00 00",  # count >> 47 != 0 -> 0x16c338c
    0x16C196D: "48 c1 e6 11",               # shl $0x11
    0x16C1971: "8b 02 44 21 c0 a8 01 74 7e",  # (%rdx) & meta+0x10 flag, else 0x16c19f8
    0x16C1A02: "48 89 4c 24 30 48 c7 44 24 08 00 00 00 00",  # blobGasUsed Some, blobGasPrice None
    0x171FA5F: "0f 57 c0 0f 29 84 24 f0 00 00 00 48 8d 74 24 20 48 8d 94 24 f0 00 00 00",  # zeroed rdx
    0x299DDF7: "48 83 7b 40 00 74 2b",      # writer: skip blobGasUsed when tag +0x40 is 0
}


def main():
    image = x.load_image()
    blob = image.blob
    relative = image.relative()
    checks = 0

    def at(va, n):
        return bytes(blob[image.offset(va):image.offset(va) + n])

    for start, end in FDES.items():
        assert image.exact_fde(start) == (start, end), (hex(start), image.fde(start))
        checks += 1
    for site, slot in SLOT_CALLS.items():
        assert at(site, 2) == b"\xff\x15", hex(site)
        assert site + 6 + int.from_bytes(at(site + 2, 4), "little", signed=True) == slot, hex(site)
        assert relative[slot] == 0x171F7E0
        assert image.fde(site)[0] in FDES
        checks += 1
    for site, target in CALLS.items():
        assert at(site, 1) == b"\xe8", hex(site)
        assert site + 5 + int.from_bytes(at(site + 1, 4), "little", signed=True) == target, hex(site)
        checks += 1
    for va, text in BYTES.items():
        assert at(va, len(bytes.fromhex(text))) == bytes.fromhex(text), (hex(va), at(va, 12).hex())
        checks += 1
    # Location 0x640eb38: &str file, line 19, column 13
    loc = 0x640EB38
    name_at = relative[loc]
    name_len, line, col = struct.unpack("<QII", at(loc + 8, 16))
    assert at(name_at, name_len) == b"z_forks/reth-rpc-eth-types/src/utils.rs" and (line, col) == (19, 13)
    checks += 1
    # the multiply overflow panic of the blob gas product: slot 0x64df870 at 0x16c3393
    assert at(0x16C338C, 13) == bytes.fromhex("488d3d7562d404ff15d7c4e104")
    assert relative[0x64DF870] == 0x1681DC0 and at(0x46EAF9, 33) == b"attempt to multiply with overflow"
    loc = 0x6409608
    name_len, line, col = struct.unpack("<QII", at(loc + 8, 16))
    assert at(relative[loc], name_len).endswith(b"z_vendor/alloy-consensus/src/transaction/mod.rs")
    assert (line, col) == (215, 39)
    checks += 1
    # the builder has one caller: rel32 call/jmp targets and RELATIVE values over the whole image
    import numpy as np
    arr = np.frombuffer(bytes(blob), dtype=np.uint8)
    seg_lo, seg_hi = image.offset(0x1419300), image.offset(0x1419300) + 0x4FD88A0
    code = arr[seg_lo:seg_hi]
    pos = np.nonzero((code[:-5] == 0xE8) | (code[:-5] == 0xE9))[0]
    rel = (code[pos + 1].astype(np.int64) | code[pos + 2].astype(np.int64) << 8
           | code[pos + 3].astype(np.int64) << 16 | code[pos + 4].astype(np.int64) << 24)
    rel = np.where(rel >= 1 << 31, rel - (1 << 32), rel)
    hits = 0x1419300 + pos + 5 + rel == 0x16C1830
    assert [0x1419300 + int(p) for p in pos[hits]] == [0x171FA7A], [hex(0x1419300 + int(p)) for p in pos[hits]]
    assert not [k for k, v in relative.items() if v == 0x16C1830]
    checks += 1
    text = subprocess.run(["llvm-objdump", "-d", "--no-show-raw-insn", "--start-address=0x16c2dcd",
                           "--stop-address=0x16c2eae", str(x.BINARY)], capture_output=True, text=True, check=True).stdout
    for needle in CLOSURE:
        assert needle in text, needle
        checks += 1
    print("static checks: %d passed" % checks, flush=True)

    rc = subprocess.run([sys.executable, "-B", str(HERE / "receipt.py"), "--check"]).returncode
    if rc:
        return rc

    import receipt
    seen = set()
    for case in receipt.vectors():
        r = receipt.Receipt(image)
        r.run(case)
        seen |= r.m.seen
    for start, end in ((0x171F7E0, 0x171FB30), (0x17177D0, 0x1717AEB), (0x16C1830, 0x16C33E5)):
        insns, va = [], start
        reader = lambda a, n: image.blob[image.offset(a):image.offset(a) + n]  # noqa: E731
        while va < end:
            row = x.decode(reader, va)
            if row.op != "int3":
                insns.append(va)
            va += row.size
        hit = sum(v in seen for v in insns)
        print("coverage %#x: %d of %d instructions executed" % (start, hit, len(insns)))
    return 0


if __name__ == "__main__":
    sys.exit(main())
