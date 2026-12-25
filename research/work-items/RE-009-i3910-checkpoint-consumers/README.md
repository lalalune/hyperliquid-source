# RE-009 #3910 · Checkpoint row consumers and hash expansion

Storage, Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base f51bdd2b33. Does the [row arithmetic](../RE-009-i3910-checkpoint-rows/README.md)
extend to whole Rayon consumers, including the calls to encode and expand each row?

## Evidence

ELF virtual addresses, exclusive ends. Each call from the
[bridge](../RE-009-i3910-checkpoint-rayon/README.md) reaches a distinct
FoldFolder::consume_iter. The last two columns give call sites inside it.

| Table | Bridge call | Consumer range | Encoder call → entry | Call to 0x36c6100 |
|---|---|---|---|---|
| Es | 0x3ebe9e8 | 0x43d7470..0x43d7720 | 0x43d7560 → 0x3c29370 | 0x43d7578 |
| Ea | 0x3ebe6cf | 0x43d79b0..0x43d7c40 | 0x43d7a83 → 0x3c29090 | 0x43d7a9b |
| Ec | 0x3ec163c | 0x43d7720..0x43d79b0 | 0x43d77f5 → 0x3c29210 | 0x43d780d |

The three 0x30b8 frames use three page probes. The input at +0x1070
survives zero rows. At 0x43d77d0, 49 8d 54 24 20 forms the value
address in rdx. The key goes to +0x50 and 48 89 54 24 70 also stores
rdx beside it. The encoder reads both rsi and rdx. Account and slot
values start at +24 and +56 in rows of 96 and 88 bytes. Contract rows
advance by 40. At 0x43d77fa, 4c 8d bc 24 90 20 00 00 selects +0x2090
for the XOF output. One and the preimage length follow at +0x2890
and +0x2898. Each loop copies 2064 bytes four times. It copies +0x1070
to +0x50 and +0x2090 to +0x860, combines those two summaries and
copies +0x50 through +0x28a8 back to +0x1070. Both u64 sums saturate,
1024 big-endian u16 lanes wrap. Each 35-byte protected interval covers
both calls. Unwind cleanup frees nonempty capacity times 2064 and resumes.

## Implementation and comparison

[batch.rs](batch.rs) adapts the MIT checkpoint fold, the
[account and slot encoders](../RE-009-i3923-abci-lthash-entry-link/README.md),
[code layout](../RE-009-i3923-abci-lthash-bytecode/README.md) and
[expansion](../RE-002-node115-dep-vendored-crates-blake3-proof/README.md).
An in-place pair initializes its right summary before moving the
accumulator. Retaining the encoder as a function pointer preserves
the separate value argument. These are sufficient compiler inputs.
Original Rust types, stack lifetimes and use of MaybeUninit remain
inferred. No function pointer table in the target is inferred from the probe.

The earlier returned digest left the consumers 16 bytes short at
672/640/640. An ordinary tuple introduced an extra copy (Ec 667).
Passing the key and reference together as a single encoder argument
reached 688/656/656 but used rax for the value and failed the encoder
ABI. Filling the output buffer directly gave 343 vs 398 bytes for
expansion. Filling a local array before writing the output reproduces
398. Allocating the address after preparing the account payload gave
382 vs 384. Allocating it first recovers the complete encoder.

[census.py](census.py) checks complete STT_FUNC and FDE extents,
the stack copy graph, operand bindings, CIE personality, CFI and LSDA.
[bodies.bin](bodies.bin) stores the three raw compiler bodies in table
order. [census.json](census.json) includes all differing indices and
explicit masks. Each consumer has three PLT32 and four GOTPCREL fields
of four bytes with addend -4. Each matches only its own indexed FDE
under that mask. S+A-P evaluated at target layout reproduces all fields.
The GOT slots 0x64df508 and 0x64df4a0 bind memcpy and sdallocx, the
latter at 0x635de30. Resume uses 0x63f0a50. CFI and all 72 LSDA bytes agree.

* Three new storage-allocated Rayon dependency windows. Zero raw-equal,
  three relocation-qualified, zero unmatched. Raw 660/688, 628/656,
  628/656. Total 1916/2000 raw and 1916/1916 outside 21 fields.
* The same builds reproduce the six distinct helper bodies outside
  compiler relocations. The three encoders, slot reversal 0x43bee90,
  concat 0x3d9e820 and XOF 0x36c6100 receive no new credit. Shared
  bodies are checked across builds and stored once. The helper masks
  also include PC32 data operands. The two IV loads use one literal
  with addends -4 and 12. Four trailing CFI no-ops occur in the
  account encoder and concat objects. The core Location agrees.
  At 0x646ec98 the original bounds Location ends in
  revm-bytecode/src/bytecode/mod.rs at 342:25. The probe points to
  batch.rs at 112:31. Only the reference placement matches here.

## Reproduce

Repository root, Linux x86-64, rustc 1.95.0 (59807616e, LLVM 22.1.2),
GNU ar and nm 2.42, Python 3.12.3, Capstone 5.0.7, pyelftools 0.33.
[build.sh](build.sh) uses the existing locked offline Rayon 1.10.0 and
BLAKE3 1.7.0 builds, opt-level 3, ThinLTO, overflow checks and 16 CGUs.
Only independent tests run. No captured program executes.

```sh
set -eu
p=research/work-items/RE-009-i3910-checkpoint-consumers
(cd "$p" && sha256sum -c MANIFEST.sha256)
for i in a b; do
    bash "$p/build.sh" work/cu30$i >work/cu30$i.log 2>&1
    python3 -B "$p/census.py" work/cu30$i >work/replay30$i.log
    cmp "$p/offline.log" work/replay30$i.log
done
python3 -B "$p/controls.py" work/cu30a >work/control30.log
cmp "$p/controls.log" work/control30.log
```

Both builds reproduced [offline.log](offline.log). Each passed seven
tests covering preimages, the independent ABCI XOF, zero, one, two and
seven rows, exact maximum, overflow, wrap and invalid original length.
Vendored rayon-core warned about static mutable references. Initial
recording used --write and registration used --register then make catalogue.
Shifted starts, truncation, a low-bit flip at every placed byte, shifted
destinations and shifted exception tables fail. [controls.log](controls.log)
records twelve object mutations covering code, displacement, addend and LSDA.

## Limits

The caller builds still differ. The local serial folds measure 588 vs
639, dispatchers 718 vs 769, and bridges 774/790/790 vs 790 each with
instruction differences even at equal length. Other packets reproduce
these separately. Native linkage, further callees, complete data,
vtable ownership and the storage denominator remain open. No gate
change. Next test whether moving summary allocation into the record
crate also recovers the bridge and row consumer in one compilation.

Lock pin updated 2026-12-23: `build.sh` now pins `src/node115-db/checkpoint-hash/Cargo.lock` at SHA-256 `266993296cf556d10ac6f4516786e25c915538c3d0eab2bc2d6395c0d706cd28`. The old pin (`444bb4a9...`) failed after `68ab6f85a1` moved `cpufeatures` from 0.3.1 to 0.3.2 and added `libc`. With the new lock the rebuild still binds every window of this packet by code equality outside relocation fields (see the `--build-sh` rows in [unwind-sweep-storage offline.log](../RE-002-i11364-unwind-sweep-storage/offline.log)).
