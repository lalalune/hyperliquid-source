# RE-004 #3908 quantity notification continuations on #115

Linux x86-64, artifacts/node/115/hl-node, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Independent MIT Rust in src/node115-quantity-notification/lib.rs. This sole crate
unit uses std and includes ../node115-quantity-change/lib.rs for the caller
boundary. No Cargo dependencies. The earlier RE-004-node115-quantity-notification
packet stops at the first diagnostic. Row::settled_cost and the action-dispatch
vault settlement caller already compute returning values. Neither exposed
selective continuation through a pair of diagnostics in this keyed update.

## Observations

The verifier reads three actual .eh_frame entries, decodes with Capstone in
64-bit detail mode and checks local jump destinations in the 864-byte body.
The caller at 0x4207061 passes key and new bits in RDX and RCX to 0x4483500.
The row store at 0x4483692 separates old and new size checks. Their signed
branches reach calls at 0x44837e5 and 0x4483821. Each return installs all ones
in RCX and rejoins after doubling. Subtracting this from the budget borrows
or leaves zero, so the existing nonpositive base fallback applies.

The narrow quotient path branches on no carry at 0x44837a3. The wide path
branches on carry at 0x4483765. Both overflow paths reach 0x44837b4. After
return the saved operands are added again. MOV preserves carry, so CMOVAE
leaves all ones on overflow. The subtraction of R8 still happens. Its borrow
edge is unreachable from this saturated sum for any u64 old cost. A normal
sum can borrow at 0x4483767, clearing R14 before 0x4483778. The next store
at 0x448377e commits R14 to group+0x48.

All four calls use 0x64e4ea8 relocated to 0x4524e40. RSI references resolve
to impl_sz.rs for the two size sites and impl_ntl.rs for both aggregate sites.
These resemble Rust location records. The helper consumes the first 20 bytes
and has a normal return at 0x4524ec4. No guarantee of return is inferred.

## Evidence

Change types: non-ui

Proof of change: notify_with_diagnostics lets a caller choose normal return or
stop independently at each boundary. notify retains first-stop behavior.
With M = u64::MAX, divisor 1 and zero multiplier, MIN to 1 yields costs 35
and M. Aggregate 1 overflows then yields M-35 on return. Reversing quantities
with aggregate 7 yields 7+35-M, hence zero on return. Stopping at the second
event instead preserves 1 or 7 with the new quantity installed. Narrow costs
40 and 50 distinguish exact M from M+1 by event count despite identical stores.

Test results: run from repository root on the submitted revision. The verifier
runs both locked offline Rust 1.95.0 profiles with two jobs and prints commands.
Both pass 13 tests including two imported tests. Two in-memory inversions of
carry conditions are rejected by decoded instruction checks after digest validation.

Runtime logs: offline.log captures static observations and real Rust tests.

```sh
p=research/work-items/RE-004-node115-part-assets-20-proof
python3 "$p/verify.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
make doctor
make verify
cargo +1.95.0 fmt --manifest-path src/node115-quantity-notification/Cargo.toml --check -- --config skip_children=true
cargo +1.95.0 clippy --offline --locked -j2 --manifest-path src/node115-quantity-notification/Cargo.toml --all-targets -- -D warnings
```

Static comparison only. No target execution, masks, compiler identity, registerable
byte window or gate. Continue assumes preserved borrowed state. Reporter effects,
unwind, native index layout and pointer validity remain outside this model.
