# RE-012 #3921 Info API mode-four position requirements

Linux x86-64 node #115 SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Working base 3d8b4c5ec7f38fbea1526f964ad9ef65d987c10a. Independent Rust in src/info-api/src/position/{cache,cross,caller,isolated}.rs. Same locked crates.

## Evidence

Change types: non-ui
Proof of change: [base](before.log) stops at GroupModeTwo on the first saved cross position. The same caller now returns 2000000 666666 500000 4622292876754172511 through the deduction and price scan.
Runtime logs: [offline comparison](offline.log), [focused Cargo, Clippy and regressions](tests.log).
Test results: 925 new cases and 2082 prior inputs at each of rustc opt 0 and 3. Cargo passed 46 tests. Cross-tree 1512, token-tree 652 and token-ring 661 passed per build.

Four full FDEs, ELF VAs, text offsets VA minus 4096. Bytes and bit flips in offline.log. See position-zero-adjustment for 0x2a8870f loading the first group's +0x509 into ECX and passing mode 4 in EDX. 0x447c41f clears inclusion, passes mode as ECX and cap in R8D, and calls 0x3beb980 through 0x64e6d20. The +0x148 mark vector belongs to group zero. Nonzero saved tags skip before indexing at 0x3bebb18. The 72-byte ring or 0x37c5ba0 cursor supplies the asset and payload. 0x3bebbaf forwards the mark and both bytes to 0x448b800 via 0x64e95d8. Its signed checked product and unsigned magnitude feed the computed dispatch. Read five signed offsets at file offset and VA 0x7cf4cc. Mode 4 lands at 0x448b868, mode 2 at 0x448b890. CMOVB caps the saved unsigned dword +4 by the zero-extended byte. DIV selects 32 or 64 bits. A zero divisor stops locally. The +8 product and +16 quotient feed signed and unsigned saturating sums. The +8 result at 0x3bebd10 is sign-checked only after iteration, then subtracted before the existing adjustment. Other accumulators and DL are unused here.

The oracle takes the larger of two floor quotients on logical rows. Covers both DIV widths, MIN, unsigned high divisors, isolated skips, invalid marks after requirement overflow, parent corruption, 64 ordered saturation pairs across tree and wrapped ring layouts and 32 populated double-index projections. Reuses position-zero-adjustment/check.rs. Replays old miss-index and miss-flags inputs with the zero default verified on deferred routes. An impossible capacity-zero nonempty ring now stops at ContextSnapshot. Historical logs unchanged.

## Reproduce

From repository root at this revision, work/ present. Tool versions, input and result digests, and source hashes in offline.log. Only independent Rust executes.

```sh
export RUSTUP_TOOLCHAIN=1.95.0
d=research/work-items/RE-012-i3921-info-api-reference-placements
p=$d/position-zero-fold
bash "$p/before.sh" | diff - "$p/before.log"
python3 -B "$p/replay.py" | diff - "$p/offline.log"
bash "$d/position-accounts/tests.sh" position-cross-tree/replay position-token-tree/replay position-token-ring/replay
make verify catalogue-check
```

Assumes well-formed immutable snapshots and returning overflow diagnostics. No cache writes, exceptional effects, compiled identity, masks, registration or gate claimed. Next trace the unflagged aggregate branch of 0x2c659cb through its group iteration and final reduction.
