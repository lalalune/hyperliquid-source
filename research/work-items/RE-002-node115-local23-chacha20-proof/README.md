# RE-002 #3929 · ChaCha RNG cursor placement in two #115 u64 callers

Component `vendored-crates`, local23-chacha20. Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference revision `50c407a783c398ab551bad9d46a5da42fc49af59`.

## Finding

The vendored RNG and two #115 callers agree on word selection across a
64-word boundary. Their cursor storage differs. A direct substitution of
the vendored BlockRng layout at these calls would alias the first output
word. Both callers store the new index **before** reading that word.

The independent implementation under `src/node115-l1-block-number-precompile`
locks proptest 1.12.0 to chacha20 0.10.2 with rand_core 0.10.1. The proptest
manifest selects rng with defaults off. Its test_runner/rng.rs ChaCha arm
calls next_u64 on ChaCha20Rng. In the MIT/Apache-2.0 chacha20 src/rng.rs
macro, try_next_u64 forwards to BlockRng::next_u64_from_u32 with 4 × 16
u32 results. In rand_core src/block.rs, index and set_index use results[0].
The source writes this u32 after collecting the pair. These are source
and lock observations only. No build or feature activation is assumed.

## Static observations

The prior RE-001 thread-rng site census identifies refill calls. Here the
unit of comparison is the complete cursor decision through pair formation,
including the joins from both call slots. All addresses are PIE VAs.

| Caller FDE start | Base | Cursor decision starts | Join for index 63 | Join for index >63 | Pair register |
|---|---|---|---|---|---|
| 0x1562120 | R14 | 0x156215c | 0x1562224 | 0x156224f | R14 |
| 0x5a8a1d0 | RBP | 0x5a8a1fd | 0x5a8a2d8 | 0x5a8a303 | RAX |

Both load a qword at base+0x110 and compare unsigned with 63. Below 63
they store i+2 and read eight bytes at base+0x10+4i. At 63 they preserve
the dword at base+0x10c in R15D or EBX across the call, store 1 and put
the fresh first word in the high half via shift and OR. Above 63 they
store 2 and load the first fresh qword. The second caller also updates
RCX before rejoining at 0x5a8a233.

The normal calls pass (base+0x120, 6, base+0x10) through RELATIVE slot
0x64e0980 to 0x5bba800. Sixteen 16-byte inline stores cover RDX+[0,256),
ending exactly at the cursor. The alternate calls pass (base+0x120,
base+0x10, global value) through 0x64e0988 to 0x5bb9850. Its entry saves
RSI and RDI in RBX and R14. The call at 0x5bb98d1 uses (R14,6,RBX)
through the normal slot. The log gives all eight caller PCs and raw joins.

Assume SysV preserved registers, normal returns and valid output on
success. The verifier checks alternate entry and call operands only,
without proving intervening paths or runtime selection. The four indexed
FDEs use signed PC-relative starts at FDE+8 and four-byte ranges. The
script checks those fields and full linear decode, then selected instruction
sequences. No catalogue matching, masking or target execution. The layout
difference excludes direct cursor compatibility here. It cannot identify
the supplying crate uniquely, exclude adapters or other uses, or establish
target ownership of 0.10.0, 0.10.1 or 0.10.2. No gate changes.

## Offline replay

Tested with Python 3.12.14, pyelftools 0.33 and Capstone 5.0.7 in x86-64
Intel detail mode. From the repository root with the pinned ELF present,

```sh
p=research/work-items/RE-002-node115-local23-chacha20-proof
python3 -B "$p/verify.py" >work/recheck
diff -u "$p/offline.log" work/recheck
(cd "$p" && shasum -a 256 -c MANIFEST.sha256)
```

Two fast paths and eight refill edges passed. After digest verification,
the script separately re-decodes in-memory changes to redirect the store
at 0x1562224 to output word zero and the saved load at 0x5a8a247 to word
62. Both fail the operand check at the changed PC. Raw bytes, source
hashes and unmasked target body hashes are in offline.log.
