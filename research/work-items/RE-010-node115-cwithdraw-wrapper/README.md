# RE-010 · Central CWithdraw wrapper

Linux x86-64 node #115, `artifacts/node/115/hl-node`,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
This comparison covers arm 61 in the `action-dispatch` component.
It uses the unchanged [account-wrapper source](../RE-010-node115-account-wrappers/main.rs)
and preserves that packet's [original mismatch](../RE-010-node115-account-wrappers/records.json).

## Observations

The signed dword at 0x609f00 + 61 × 4 selects 0x2bdad9d. The central
router loads the amount at action +0x28 into RCX before the call at
0x2bdadaa. The callee covers 0x2c16460 through 0x2c168db exclusive.

After the override and alias lookups the wrapper probes the prior-key
tree for the original and effective users. Its first inner loop at
0x2c165d0 decrements the remaining byte count in R12 by 20 and
increments the index in RBX after each comparison. RBX selects the
child at 0x2c1661e. In the original build those two registers were
interchanged across seven instructions. Both builds have the same
body length, and the baseline replay reproduces all 14 differing
non-relocation byte offsets.

The two checks at 0x2c16710 and 0x2c16749 use the effective key. The
second receives flag zero. Only then does 0x2c1675b load the exclusive
limit 0x0ccc_cccc_cccc_cccc. The failure path at 0x2c16888 writes
0x154 with the amount under outer tag 15. At 0x2c1677c the accepted
path passes the original user and amount to 0x2c697a0. A word of
0x1a2 produces tag 14. Errors use the common copy at 0x2c16835.

## Comparison

Adding `-Cpasses=function(codegenprepare)` to the previous rustc command
reproduces the register choices. The probe uses no edits to Rust source,
IR, emitted code or the input ELF. The original compiler settings remain
unknown. Two separate builds agree on the symbol, body and relocations.

Of 1,147 bytes, 1,096 agree directly. All 1,091 bytes outside 14
four-byte ELF PC32, PLT32 or GOTPCREL fields agree. The verifier checks
each field's kind, symbol, addend, linked destination and applicable
slot binding. All 250 decoded instruction boundaries agree. A mutation
at each position must fail either the byte comparison or destination
check. No registers, local branches or stack displacements are masked.
The wrapper uses opaque calls. The staking transition, other callees,
referenced data, unwind metadata and whole-file layout require their
own comparisons. The result adds one relocation-qualified body and
zero raw-equal bodies.

## Evidence

Change types: non-ui

Test results: Linux x86-64 worktree based on `043140db1f03cf49f10d462436a5f385ad28abb3`. The handler admission suite passed 104 tests in each profile, including exact threshold and withdrawal queue checks. Both closure tests passed. [Validation log](validation.log) retains commands, tests and summaries, with compiler warnings omitted.

Proof of change: [Comparison records](records.json) and [raw rebuilt section](rebuilt.hex) reproduce the baseline offsets before verifying that the extra compiler pass leaves zero differences outside the fields.

Runtime logs: [Offline comparison](comparison.log) includes the target digest and 1,147 mutation checks. No captured process was started.

## Replay

Use Python 3.14, Capstone 5.0.7 and rustc 1.95.0.

```sh
e=research/work-items/RE-010-node115-cwithdraw-wrapper
h=research/work-items/RE-010-node115-action-dispatch-logic-byte-matches/harness
d=$PWD/work/re010-dispatch
for i in 1 2; do
  CARGO_TARGET_DIR="$d/probe-$i" CARGO_BUILD_JOBS=2 cargo +1.95.0 rustc \
    --offline --locked --release --manifest-path "$h/Cargo.toml" -p ad_val_ref -- -Csave-temps
done
python3 -B "$e/verify.py" --probe "$d/probe-1" "$d/probe-2"
cargo test --offline --locked --manifest-path src/action-dispatch/Cargo.toml --test handler_admission
cargo test --offline --locked --release --manifest-path src/action-dispatch/Cargo.toml --test handler_admission
python3 -B -m unittest -v tests.test_action_dispatch_closure_115
make catalogue
python3 -B -m unittest tests.test_node115_catalogue.CatalogueTests.test_dependency_bytes_do_not_count_as_first_party tests.test_first_party_byte_census_115 -v
(cd "$e" && sha256sum -c MANIFEST.sha256)
```
