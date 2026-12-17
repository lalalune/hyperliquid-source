# RE-011 #3918 HyperEVM 0x0808 admission order

Component evm, Linux x86-64 node #115
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 9c844f7e82bbbb3e6ad46d2692048912921e2c08.

## Reproduce

Use repository root at this packet commit with the logged tool versions,
Python Capstone and src/evm/Cargo.lock. Only reconstructed Rust runs.

```sh
q=research/work-items/RE-011-i3918-precompile-routing/spot-admission-order
bash "$q/replay.sh" >work/admission.log && diff -u "$q/offline.log" work/admission.log
(cd "$q" && sha256sum -c MANIFEST.sha256)
```

For the negative baseline set q to the absolute packet directory and
run in a separate checkout of the base revision with work/ present.

```sh
python3 "$q/../spot-read-0808/vectors.py" work/order.in
cargo build -q --locked --offline --manifest-path src/evm/Cargo.toml
rustc --edition=2021 "$q/oracle.rs" -L dependency=src/evm/target/debug/deps --extern evm=src/evm/target/debug/libevm.rlib -o work/order
work/order work/order.in
```

## Evidence

Change types: non-ui
Test results: before.log retains the failing assertion with 31720/76176 mismatches. offline.log records zero after, 25 tests, 19044 callback cases with 15911 book calls and 40000 context ABI outputs per debug and release build.
Proof of change: both SpotSnapshot entry points in src/evm/src/precompiles.rs preserve gas, invalid input and range responses without demanding unrelated metadata. src/evm/tests/spot_dense.rs also nulls the vector below final gas to check that pricing still matters.
Runtime logs: before.log and offline.log include the failure, ELF VA excerpts, FDE records, fixture hashes and offline comparisons. The standalone context oracle emits an unused fixture runner warning.

## Observation and interpretation

0x38e3604 rejects lengths above 2000. Through 0x38e3624 the
threshold is 33 times length plus 1000. Only then is RSI retained
and the decoder called. Tag 12 admits the integer. The other arm
reaches 0x38e37a8. At 0x38e3730 the state pointer is loaded, but
invalid high residues and low IDs above 9999 reach tag 0x66
without dereferencing state. Smaller IDs compare only the count
at +0x20 before pricing. The book call at 0x38e387a precedes the
second comparison at 0x38e391c with the larger constant 2056.

The oracle reuses ../spot-read-0808/vectors.py with target constants,
jump tables and literals. Each row runs on both entry points with
both empty and count-two images. The latter overrides the original
10001-entry direct bound. Unavailable required maps or books give
adapter None even if output gas would fail. State-independent range
errors omit the unused context load. This projects logical responses,
not faults on invalid pointers. After admission the adapter still
materializes complete dense maps. Native hash probes, allocation,
compiled identity and masks are unmeasured. No gate or registration.
Next isolate direct exclusion hits before decoding unrelated maps.
