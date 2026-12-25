# RE-001 #17906 · Paired WireQty inputs in the Rust Order writer

Action-wire and assets, Linux x86-64 node #115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Reference 6678cb6ab33ac00f065c5ff38d2116eebd7cc8d0. The crate, parent
packet, wire_qty_normal_form.py and focused tests had no changes in
the shallow main comparison at 2ae082b77fefb23560547ae75ef8bfa2b74b9a25.

## Reproduce

From repository root with rustc 1.95.0 (59807616e), Python 3.12,
pyelftools and Capstone. Use a dedicated Cargo target directory with
one build of each dependency. The replay compiles the first-party
library again directly with rustc, default debug settings and no
optional features. Only the synthetic Rust driver is executed.

```bash
p=research/work-items/RE-001-node115-wire-qty-normal-form/i17906-order-pair
cargo build --offline --locked --manifest-path src/node115-alt-trading-action-serialize/Cargo.toml --target-dir work/order17906
bash "$p/run.sh" work/order17906 >work/pairfreshlog
diff -u "$p/results.txt" work/pairfreshlog
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

## Evidence

The sibling i17906-modify-order and i17906-order-fields comparisons
established field routing but left the Rust output on boundary pairs
unmeasured. In original node ELF VAs the Order body at 0x2893980 reads
+0x10 into RSI and +0x18 into R15. Calls at 0x28939b1 and 0x28939be
resolve to 0x41c57f0 with the second input moved from R15. That entry
tests RSI and jumps to 0x41c5b3c for sign-set words. The parent packet
identifies the unwrap error and l1/src/wire_qty.rs location. results.txt
records the two actual FDEs, complete body hashes, bytes at both sites
and driver stream hashes. No masks.

## Implementation and comparison

check.py uses the parent theorem's split-limb recurrence with constants
read from #115. It inserts the decimal point at the derived scale,
independently of the Rust formatter in types.rs. Inputs straddle powers
of ten, the low limb carry, bit 62 and the signed maximum, rounded to
multiples of 10^0 through 10^8 and their neighbors. Reverse pairing
places each quantity in each field. The Rust driver serializes limit
orders with and without a leading-zero client ID. The comparator checks
field order, quoted price and size, omission and full ID text after
removing line feeds from pretty JSON. Five controls substitute swapped
fields, an omitted ID, a lost nibble, excess scale and a valid result
on the sign-set path.

## Results and limitations

The target establishes integer preparation and the error branch.
Rendering that preparation as minimal decimal text is the interpretation
tested here. The Rust panic text belongs to the model. Neither the
captured formatter's output, panic payload nor unwind equivalence is
established. No new byte window, registration, hosted pass or gate.
Next resolve the formatter reached after scalar preparation against
the two Rust strings, including its zero case.

The cached Cargo serializer and a fresh rustc build against the same
dependency directory produced identical logs. All 694 sign-clear
cases (347 distinct raw quantities, two ID states) and 12 sign-set
cases passed. All five substitutions were rejected. This adds an
end-to-end Rust check of both fields against the target arithmetic.
The previously reported shift failure also did not reproduce with
`PYTHONPATH=tests python3 -B -m unittest -v test_wire_qty_normal_form.WireQtyNormalFormTests.test_actual_inverse_reciprocal_and_shift_counterfactuals`
as part of the focused normal-form run. No implementation change.
