# RE-002 #11388 fee-history poll shared cleanup tail

Component evm-rpc, reth-rpc-eth-types. Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base ee14227b59fec3e86beaf5e06c509d32e8c54100. Independent MIT Rust model.

## Reproduce

From repository root on Linux x86-64 with work/ present

```sh
d=research/work-items/RE-002-i11388-fee-history-drop-inlining/poll-cleanup-tail
python3 "$d/replay.py" | diff -u "$d/offline.log" -
(cd "$d" && sha256sum -c MANIFEST.sha256)
```

Versions in offline.log. Uses the sibling error-dispatch ELF reader and checks,
Capstone detail mode and pyelftools RELA records. Only the std-only tail.rs
model executes (rustc +1.95.0 -O). No captured execution or Cargo dependencies.

## Evidence

The poll-unwind-transfer packet stopped at the call at 0x2a21977. On return
0x2a2197c reloads r13, moves r15 to r14 and jumps to 0x2a21ac8 within the
8013-byte poll bounded by FDE 0x116b71c. The log records this edge and
the entire continuation through the call at 0x2a21c5c, exclusive end 0x2a21c61.

Observed indirect calls all use slot 0x64df4a0 (R_X86_64_RELATIVE addend
0x635de30), rdi from the pointer column, rsi the low 64 bits of count
times stride, edx zero. Each requires the corresponding nonzero flag.
Offsets are hexadecimal relative to r13 unless marked stack (rsp).

| Event | Flag | Count | Pointer | Stride | Additional condition |
|---|---|---|---|---:|---|
| free0 | 2ea | 110 | 118 | 8 | nonzero |
| free1 | 2eb | f8 | 100 | 16 | nonzero |
| free2 | 2ec | e0 | e8 | 8 | nonzero |
| free3 | 2ed | c8 | d0 | 16 | nonzero |
| free4 | 2ee | a8 | b0 | 8 | signed positive |
| free5 | 2f2 | stack 1d0 | stack 1f0 | 8 | doubled count nonzero modulo 2^64 |
| free6 | 2f1 | 10 | 18 | 8 | signed positive |

Flag 2e9 gates 0x29f1000 on field +128. Each flag through 2ee clears
after its stage even when skipped. The tail stores 2 at +2e8 and calls
0x29eaf30 with rbx before free5. It clears +2f2, leaves +2f1 alone,
stores 2 at +2f0 and passes the saved r14 to 0x63f0a50. Names free,
owner and resume describe inferred roles. No helper body equivalence.

## Differential result and limits

Two builds and runs produced identical logs. All 2311 event sequences
matched the static instruction walk, including pointer source, byte count,
call order and byte stores. All 82 instructions in the selected continuation
were visited across the cases. Inputs cover 256 Boolean flag combinations
times nine shared counts plus seven mixed count vectors. These include
synthetic unreachable values to distinguish machine predicates. In particular
2^63+1 passes free5 but fails free4 and free6. Replacing signed with zero
testing, halving a stride, removing doubling or altering the final state
each produced a witness in the log. The initial decoder lacked the mutated
scale-one LEA case. Replay now evaluates both scales from the operand.

Assumes returning intermediate calls and stable inputs across them.
No nested unwind, pointer validity, full poll, linked crate or byte match
claim. No masks, registration or gate requested. Next resolve which
normal-path stores initialize the saved stack count and pointer for free5.
