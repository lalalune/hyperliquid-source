# RE-004 #3913 fees · part-fees-09 · base amount precision

Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base b7afab26968638c5f50e58fd5f8796fe725a398a. Independent Rust change in
src/node115-fees/src/credit.rs and tests/base_fee_cap.rs within that crate.
The parent crate links assets and seven local fee crates. This path uses
primitive arithmetic. The separate indexed-credit consumer is outside this test.

## Evidence

The prior RE-004-node115-fill-fee-scaling packet identifies the cap and calls.
The new observation is the lifetime of r12. FDE 0x12a56f4 covers
[0x44896f0,0x448a362). All 94 jump targets land on decoded instructions.
See offline.log for bytes and direct call xrefs. The side-kind jump at
0x4489b38 skips the three settlement calls but reaches the stack reload.

On the nonnegative path, r12 from input +0x258 survives conversion to xmm1.
0x4489924 compares r12 against 184467440737095516. Strict unsigned above
jumps over both multiplication and the conditional overwrite of r12.
Otherwise xmm1 times the double at +0x4e0 passes through conversion and
bounds checks. The probe uses finite nonnegative products within the clamp.
At 0x44899df the high half of r12 times 0x346dc5d63886594b goes to
rsp+0x18 and the reload shifts right 11 at 0x4489e5a.

The mapping to the base element of compute_fill_fee_triple follows the
crate's inferred lane names. Previously a unit scale converted the input
to double and back before comparison. The cap rounds upward by four,
incorrectly bypassing the rate. Above cap, 184467440737099999 rounds up
to the next multiple of 10000, adding one. The new shared rate step takes
the original integer for base and retains both scaled conversions.
before.log is the tail of the unmodified implementation's test run with
the new tests (exit 101). Both cases now pass.

## Replay from root

Linux x86-64 rustc 1.95.0 (59807616e), LLVM 22.1.2.
Initial make doctor and make verify passed on base. Run the focused checks with

```sh
p=research/work-items/RE-004-node115-part-fees-09-proof
mkdir -p work/f09
cargo +1.95.0 test -j2 --locked --offline --target-dir work/f09/target --manifest-path src/node115-fees/Cargo.toml --test base_fee_cap
cargo +1.95.0 test -j2 --locked --offline --target-dir work/f09/target --manifest-path src/node115-fees/Cargo.toml
python3 -m unittest tests.test_fill_fee_scaling_115
python3 "$p/verify.py" > work/f09/replay.log
cmp "$p/offline.log" work/f09/replay.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

121 Rust tests and three prior Python checks passed. The verifier statically
decodes the pinned ELF, rejects a local ja to jae mutation, and checks the
compiled crate against a manual reading of the base path using the decoded
cap, multiplier and shift. Four inclusive ±1024 neighborhoods times three
rates yield 24588 comparisons. Only independently built Rust runs.
Sign-bit inputs retain the previous Rust fallback. Native exceptional
paths, reachability under live limits, downstream ledger effects and
compiler identity remain open. No byte window or gate claimed.
