# RE-010 · ValidatorL1UpdateReferenceOracle wrapper

Linux x86-64 node #115. SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `043140db1f03cf49f10d462436a5f385ad28abb3`. Independent MIT probe.
Only offline Rust tests run. No captured program or byte probe was executed.

## Question and observations

Does a Result carrying a vector success reproduce the complete wrapper?
Table 0x609f00 cell 24 (tag 0x9e) selects 0x2bdac69. It adds 8 to
the tagged action pointer and calls FDE [0x2c04e30, 0x2c05369) at
0x2bdac79. Prior-key checks precede the empty auxiliary set and
0x2c202b0 and 0x2c206b0. The original 20-byte address at r12 is
copied at 0x2c0514c and passed with the payload pointer to 0x2bf1e90.

The 0x1a2 return at 0x2c05182 selects the three words written at
output +8, +16 and +24. Unaligned stores and overlapping reads in
0x2c05197..0x2c051ce are part of the comparison. A shared final byte
store at 0x2c05321 writes 12 on success and 15 on the callee error.
Admission errors have their own exits.

## Reconstruction and limits

reference.patch extends the validator probe with a generic admission
return and a closure that propagates a callee failure before constructing
the success variant. The enum's unused alternatives model layout.
Vec<u64> describes only its three words at this boundary. Neither
the element type nor the original source syntax follows from this
comparison. The helper is opaque. Its FDE digest and the separate
reference-prices static checks are recorded. The live implementation
in src/action-dispatch/src/reference_oracle.rs and its child modules
is exercised by ten offline tests.

Two separate object builds agree. 1,283 of 1,337 bytes agree raw.
All 1,281 bytes outside the 14 four-byte operands agree. Each operand
has independently checked relocation kind, addend, destination and
applicable dynamic binding. No local branch masks. All 14 operand and
23 opcode controls passed. No claim about the linked addresses,
callee implementations or whole ELF. No milestone change.

## Replay

Use Python 3.14, Capstone 5.0.7, GNU patch and Rust 1.95.0. The
independent object uses edition 2021, -O, overflow checks, 16
codegen units and thin LTO. comparison.log contains the duplicate
build comparison. validation.log extracts the offline Rust tests.

```sh
e=research/work-items/RE-010-node115-reference-wrapper
h=research/work-items/RE-010-node115-action-dispatch-logic-byte-matches/harness
d=$PWD/work/re010-dispatch
for i in 1 2; do
  CARGO_TARGET_DIR="$d/probe-$i" CARGO_BUILD_JOBS=2 cargo +1.95.0 rustc \
    --offline --locked --release --manifest-path "$h/Cargo.toml" -p ad_val_ref -- -Csave-temps
done
python3 -B "$e/verify.py" --probe "$d/probe-1" "$d/probe-2"
python3 -B research/work-items/RE-010-node115-reference-prices/verify.py
cargo test --offline --locked --manifest-path src/action-dispatch/Cargo.toml --test handler_admission oracle_
(cd "$e" && sha256sum -c MANIFEST.sha256)
```
