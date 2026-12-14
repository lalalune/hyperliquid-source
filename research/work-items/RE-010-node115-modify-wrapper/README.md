# RE-010 · Central Modify wrapper

Linux x86-64 node #115, `artifacts/node/115/hl-node`,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
This packet concerns the complete central arm 12 wrapper in the
`action-dispatch` component. Its boundaries come from the FDE and the
call at 0x2bdac2b in the central switch. The signed relative entry at
0x609f00 + 12 × 4 selects 0x2bdac1b. The target starts at 0x2c09ff0
and ends immediately before the [TwapCancel wrapper](../RE-010-node115-twap-cancel-wrapper/)
at 0x2c0a610.

## Observations

* After override and alias resolution the reducing flag at payload +78
  controls the prior-key checks. The scalar selection at 0x2c0a2c2
  receives the asset at +56. Both admission checks operate on the
  effective user. The second receives the reducing flag in R8D.
* The copy at 0x2c0a355 uses the original user. At 0x2c0a383, RCX
  points at the key and R8 points at the order at payload +24.
  R9D carries the separate mode at +80. A result of 0x1a2 produces
  unit tag 14. Other results carry the error with tag 15.
* The [earlier rebuild](../RE-010-node115-single-order-handlers/)
  yielded 1,566 bytes. This verifier reproduces the old body and
  its hash before applying [a Rust source patch](caller.patch) in
  temporary directories. The patch makes the first check's failure
  return explicit, groups the final call and result conversion in
  an immediately invoked closure and calls the wrapper with a typed
  input. The second check still consumes the key set. These changes
  reproduce the placement of the tag stores and cleanup blocks with
  the same compiler settings. No IR or instruction edits are used.
  The original source form and compiler settings remain unknown.

## Comparison

Two builds agree on the symbol, complete Rust section and all fields.
1,511 of 1,568 bytes match directly. All 1,508 bytes outside the 15
four-byte ELF PC32, PLT32 and GOTPCREL fields match. The verifier checks
the relocation type, symbol, addend and linked destination separately.
One single-bit change at each position must fail either byte comparison
or operand validation. The data and code behind these references, actual
order application, unwinding behavior and full ELF layout are separate
questions. The Rust comparison uses opaque call boundaries and contributes
one relocation-qualified body, zero raw-equal bodies.

## Evidence

Change types: non-ui

Test results: Linux x86-64 worktree based on `043140db1f03cf49f10d462436a5f385ad28abb3`. Six single-order handler tests passed in debug and release, plus five tests of the earlier comparison. See [validation.log](validation.log). Compiler warnings are omitted from the log.

Proof of change: [Full comparison](records.json) and [raw rebuilt section](rebuilt.hex) for the same target and compiler as the earlier 1,566-byte result. The direct and timed entries retain their earlier comparisons.

Runtime logs: [Offline replay](comparison.log) includes the digest and 1,568 mutation checks. The captured process was never started.

## Replay

Use Python 3.14, Capstone 5.0.7, GNU patch and rustc 1.95.0.

```sh
e=research/work-items/RE-010-node115-modify-wrapper
h=research/work-items/RE-010-node115-action-dispatch-logic-byte-matches/harness
d=$PWD/work/re010-dispatch
for i in 1 2; do
  CARGO_TARGET_DIR="$d/probe-$i" CARGO_BUILD_JOBS=2 cargo +1.95.0 rustc \
    --offline --locked --release --manifest-path "$h/Cargo.toml" -p ad_val_ref -- -Csave-temps
done
python3 -B "$e/verify.py" --probe "$d/probe-1" "$d/probe-2"
cargo test --offline --locked --manifest-path src/action-dispatch/Cargo.toml --test single_order_handlers
cargo test --offline --locked --release --manifest-path src/action-dispatch/Cargo.toml --test single_order_handlers
python3 -B -m unittest -v tests.test_action_dispatch_single_order_handlers_115
make catalogue
python3 -B -m unittest tests.test_node115_catalogue.CatalogueTests.test_dependency_bytes_do_not_count_as_first_party tests.test_first_party_byte_census_115 -v
(cd "$e" && sha256sum -c MANIFEST.sha256)
```
