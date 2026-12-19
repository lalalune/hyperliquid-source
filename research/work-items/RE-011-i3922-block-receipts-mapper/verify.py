#!/usr/bin/env python3
"""RE-011 #3922: re-derive what node #115 passes the receipt assembler for eth_getBlockReceipts.

Static data flow only, from the pinned bytes (nothing is executed): the eth_getBlockReceipts
handler 0x2a238e0 builds an iterator (zip of the block's transactions and receipt rows,
enumerated from 0, plus six pointers to block fields and the receipt Vec) and collects it through
0x2784a20 -> 0x231c200, whose next() is 0x294cfc0; that function fills the assembler metadata
and calls the RELATIVE slot 0x64e2248 (= 0x171f7e0) once per transaction.

    python3 -B research/work-items/RE-011-i3922-block-receipts-mapper/verify.py
"""

import pathlib
import subprocess
import sys

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import x86_115 as x  # noqa: E402

FDES = {
    0x2A238E0: 0x2A2487F,  # eth_getBlockReceipts handler body
    0x2784A20: 0x2784BCB,  # collect into Result<Vec<_>, _> (residual tag 3 = no error)
    0x231C200: 0x231C57E,  # Vec::from_iter, calls next() at 0x231c228 / 0x231c407
    0x294CFC0: 0x294D432,  # next(): zip + enumerate + map to the assembler
    0x171F7E0: 0x171FB30,  # receipt assembler
}
CALLS = {0x2A24349: 0x2784A20, 0x2784AA7: 0x231C200, 0x231C228: 0x294CFC0, 0x231C407: 0x294CFC0}
SLOT_CALL = (0x294D1DD, 0x64E2248, 0x171F7E0)

# Handler 0x2a238e0. Record at 0xb60(%rsp), 0x378 bytes, copied to 0x3a0 at 0x2a241f6; the same
# offsets as the eth_getTransactionReceipt poll's record (RE-011-i3922-receipt-effective-price).
HANDLER = (0x2A24126, 0x2A2434E, [
    "2a24126: movq 0xd80(%rsp), %rax",      # record +0x220 (block number)
    "2a2412e: movq %rax, 0x48(%rsp)",
    "2a24133: movaps 0xb60(%rsp), %xmm0",   # record +0x00 (base fee Option<u64>)
    "2a2413b: movaps %xmm0, 0x240(%rsp)",
    "2a24143: movq 0xe60(%rsp), %rax",      # record +0x300 tag
    "2a2414b: cmpq $0x2, %rax",
    "2a24155: movups 0xe79(%rsp), %xmm0",   # record +0x309..+0x329 (block hash)
    "2a2415d: movaps %xmm0, 0x390(%rsp)",
    "2a24165: movups 0xe69(%rsp), %xmm0",
    "2a2416d: movaps %xmm0, 0x380(%rsp)",
    "2a24175: movaps 0xb80(%rsp), %xmm0",   # record +0x20 (excess blob gas Option<u64>)
    "2a2417d: movaps %xmm0, 0x250(%rsp)",
    "2a24185: movq 0xd98(%rsp), %rax",      # record +0x238 (timestamp)
    "2a2418d: movq %rax, 0x50(%rsp)",
    "2a24192: movq 0x30(%rsp), %rax",       # receipt rows Vec {cap 0x30, ptr 0x38, len 0x40}, stride 0x28
    "2a241a1: leaq (%rdx,%rdx,4), %rdx",
    "2a241a5: leaq (%rcx,%rdx,8), %rdx",
    "2a241c9: leaq 0x18(%rsp), %r15",       # ... mapped by 0x231d650 into the Vec at 0x18
    "2a241d9: callq 0x231d650",
    "2a241e9: leaq 0xb60(%rsp), %rsi",
    "2a241f1: movl $0x378, %edx",
    "2a241fc: movaps 0xe90(%rsp), %xmm0",   # record +0x330: transactions Vec {cap, ptr, len}
    "2a2421c: movaps %xmm0, 0x2a0(%rsp)",
    "2a2426f: movq 0x2a0(%rsp), %rax",
    "2a24277: movq 0x2a8(%rsp), %rcx",
    "2a2427f: imulq $0x150, 0x2b0(%rsp), %rdx",  # transaction stride 0x150
    "2a2428e: movq 0x20(%rsp), %rsi",       # receipt Vec ptr / len (stride 0x28)
    "2a24293: movq 0x28(%rsp), %rdi",
    "2a242ab: movq %rcx, 0x780(%rsp)",      # iterator +0x00 transactions IntoIter {buf, cur, cap, end}
    "2a242b3: movq %rcx, 0x788(%rsp)",
    "2a242bb: movq %rax, 0x790(%rsp)",
    "2a242c3: movq %rdx, 0x798(%rsp)",
    "2a242cb: movq %rsi, 0x7a0(%rsp)",      # +0x20 receipt slice cur
    "2a242d3: movq %rdi, 0x7a8(%rsp)",      # +0x28 receipt slice end
    "2a242db: movq $0x0, 0x7c0(%rsp)",      # +0x40 enumerate count = 0
    "2a242e7: leaq 0x380(%rsp), %rax",      # +0x48 -> block hash
    "2a242ef: movq %rax, 0x7c8(%rsp)",
    "2a242f7: leaq 0x48(%rsp), %rax",       # +0x50 -> block number
    "2a242fc: movq %rax, 0x7d0(%rsp)",
    "2a24304: leaq 0x240(%rsp), %rax",      # +0x58 -> base fee
    "2a2430c: movq %rax, 0x7d8(%rsp)",
    "2a24314: leaq 0x250(%rsp), %rax",      # +0x60 -> excess blob gas
    "2a2431c: movq %rax, 0x7e0(%rsp)",
    "2a24324: leaq 0x50(%rsp), %rax",       # +0x68 -> timestamp
    "2a24329: movq %rax, 0x7e8(%rsp)",
    "2a24331: movq %r15, 0x7f0(%rsp)",      # +0x70 -> receipt Vec (the assembler's rows)
    "2a24341: leaq 0x780(%rsp), %rsi",
    "2a24349: callq 0x2784a20",
])
# next() 0x294cfc0: zip, enumerate and the assembler metadata at 0x90(%rsp).
MAPPER = (0x294CFC0, 0x294D2F4, [
    "294cfdb: movq 0x8(%rsi), %rbp",        # transaction cur
    "294cfe3: movq 0x18(%rsi), %rax",       # transaction end
    "294cfef: je 0x294d308",                # transactions exhausted -> None
    "294cff9: movq 0x20(%rax), %r15",       # receipt cur
    "294cffd: movq 0x28(%rax), %rcx",       # receipt end
    "294d006: movq 0x40(%rax), %rdx",       # enumerate count
    "294d040: incq %rdx",
    "294d060: leaq 0x150(%rbp), %rcx",      # next transaction
    "294d06f: movdqa (%rbp), %xmm0",        # transaction tag 5 (0x4507f0) = Option::None
    "294d074: pcmpeqb",
    "294d0c3: cmpq 0x50(%rsp), %r15",       # receipts exhausted -> None (zip)
    "294d0c8: je 0x294d2fb",
    "294d0ce: addq $0x28, %r15",
    "294d0ff: callq 0x22da790",             # transaction hash -> metadata +0x20
    "294d10e: decq %rcx",                   # metadata +0x40 = count
    "294d14b: movq %rcx, 0xd0(%rsp)",
    "294d127: movq 0x48(%rsp), %rdx",       # *(+0x48) block hash -> metadata +0x48
    "294d137: movups %xmm0, 0x28(%rax)",
    "294d140: movq (%rax), %rax",           # *(+0x50) block number -> metadata +0x68
    "294d153: movq %rax, 0xf8(%rsp)",
    "294d160: movups (%rax), %xmm0",        # *(+0x58) base fee -> metadata +0x00
    "294d163: movaps %xmm0, 0x90(%rsp)",
    "294d170: movdqu (%rax), %xmm0",        # *(+0x60) excess blob gas -> metadata +0x10
    "294d174: movdqa %xmm0, 0xa0(%rsp)",
    "294d17d: movq %rdx, 0x100(%rsp)",      # *(+0x68) timestamp -> metadata +0x70
    "294d1bf: movq 0x8(%rax), %r8",         # rows ptr / len of the Vec at +0x70
    "294d1c3: movq 0x10(%rax), %r9",
    "294d1d2: leaq 0x90(%rsp), %rdx",
    "294d1dd: callq *0x3b95065(%rip)",
    "294d2a7: movq %r13, 0x40(%rax)",       # count + 1 written back
    "294d2d2: incq %r13",
])
CONSTANTS = {0x4507F0: "05" + "00" * 15}


def disasm(start, stop):
    text = subprocess.run(["llvm-objdump", "-d", "--no-show-raw-insn", "--start-address=%#x" % start,
                           "--stop-address=%#x" % stop, str(x.BINARY)], capture_output=True, text=True,
                          check=True).stdout
    return [" ".join(line.split()) for line in text.splitlines()]


def main():
    image = x.load_image()
    relative = image.relative()

    def at(va, n):
        return bytes(image.blob[image.offset(va):image.offset(va) + n])

    checks = 0
    for start, end in FDES.items():
        assert image.exact_fde(start) == (start, end), hex(start)
        checks += 1
    for site, target in CALLS.items():
        assert at(site, 1) == b"\xe8" and site + 5 + int.from_bytes(at(site + 1, 4), "little", signed=True) == target
        checks += 1
    site, slot, target = SLOT_CALL
    assert at(site, 2) == b"\xff\x15" and site + 6 + int.from_bytes(at(site + 2, 4), "little", signed=True) == slot
    assert relative[slot] == target
    checks += 1
    for va, text in CONSTANTS.items():
        assert at(va, 16) == bytes.fromhex(text)
        checks += 1
    for start, stop, needles in (HANDLER, MAPPER):
        lines = disasm(start, stop)
        for needle in needles:
            norm = " ".join(needle.split())
            assert any(line.startswith(norm) for line in lines), needle
            checks += 1
    print("static checks: %d passed" % checks)
    return 0


if __name__ == "__main__":
    sys.exit(main())
