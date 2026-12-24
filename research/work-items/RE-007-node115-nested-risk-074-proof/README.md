# RE-007 #3916 — Which state supplies the #115 oracle in the cap dispatch arm?

Risk, nested-risk-074. Linux x86-64 node #115, artifacts/node/115/hl-node
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 35e1f98ed210f6f29a098700b47c42a10d8479a0. MIT static verifier.
Only this packet changes. It adds the dispatch-to-resolver binding, cross-checks
the layout against apply, and records replay output and file hashes.

## Scope and prior work

The assigned src/node115-risk-oracle-scaled-value/opaque/Cargo.toml has no
dependencies. Its lib.rs defines no routines. The parent main uses black_box
to retain scaled_value. The parent library reuses that source in validate_cap.
There is no production call through opaque. The relevant binary boundary
is the actual caller of the retained function.

The catalogue already assigns 0x4485840 to risk oracle-notional and
0x45547e0 to foundation map-search. The seed list was empty. The
[notional packet](../RE-007-node115-oracle-notional/README.md) found the
three calls. [Tree callers](../RE-007-node115-risk-oracle-scaled-value/tree-cap-callers/README.md)
and cap-stage cover validation and insertion. [Coin resolution](../RE-010-node115-set-oi-caps-resolve/README.md)
covered the lower resolver and excluded the length guard. The
[guards](../RE-010-i3912-action-wire-len-guards-wave1/README.md) and
[apply](../RE-010-dex-cap-apply/README.md) already have their own comparisons.
This packet connects those endpoints through both upper resolver copies,
with the lower path as a peer. No new Rust, object code, memberships or gates.

## Observations

All addresses are virtual. The verifier parses actual .eh_frame records,
decodes the complete FDEs and checks the following normal-flow slices.
Both secondary dispatch jumps at +0xa90 and +0x1148 index by the byte at
R10. Entry 7 in each signed relative table lands at dispatcher +0x1953.
This is conditional on reaching either jump. The initial dispatch uses
a different table, where entry 7 leads to +0x1c6.

| Dispatcher | Secondary table | Guard | Resolver | Vector offset | Apply |
|---|---|---|---|---|---|
| 0x2c47660 | 0x60a848 | 0x24a4e60 | 0x2c4efa0 | 0x7c0 | 0x2c44900 |
| 0x55aca20 | 0x926ca8 | 0x57c8590 | 0x55bbaf0 | 0x1330 | 0x55a6f90 |
| 0x55b2720 | 0x92733c | 0x57c8590 | 0x55bc580 | 0x7c0 | 0x55a6f90 |

* Every instruction from +0x1953 through the call at +0x1acb is checked.
  The 32 bytes at R10+8 go via stack +0x490 to the guard. Its unsigned
  length at +24 must be at most 10000 for the copy to output +8 with
  status 0x1a2. The other edge writes 0x158. The dispatch tests 0x1a2
  before moving both halves to +0x4b0 for resolution. It tests again
  before forwarding the new pair of halves via +0x4d0 to apply.
* Both calls use the same saved context at dispatcher RSP+0x50.
  Apply receives two loads at context +0x1338/+0x1340 or +0x7c8/+0x7d0.
  Subtracting the vector pointer field offset 8 predicts the resolver's
  immediate at +0xa3 independently. The distinct layouts differ by 0xb70.
  The resolver saves RSI at its own RSP+8 and adds that immediate.
  The save, adjustment and R13 setup dominate the +0x263 reload on the
  normal CFG. The verifier checks direct fixed stack stores and R13 writes
  back to the setup. It assumes ABI preservation and no aliased clobbers.
* RELATIVE entries bind the row, asset and product calls at resolver
  +0x26b, +0x29c and +0x2ed to 0x446af70, 0x421a8b0 and 0x4485840.
  The first two success payloads become R12 and R15, then RDI and RSI
  for the product. The absent-cap branch skips it. Invalid product and
  failure of the signed minimum comparison converge at +0x5a6.
  The successful container comes from the same +0xf0 storage passed
  to insertion. The product's direct call at +0xef reaches 0x45547e0.

## Differences and limits

[offline.log](offline.log) records unmasked differences. The existing parent
probe differs in 10/351 bytes inside the three four-byte fields at 240, 341
and 347 (PLT32, PC32, GOTPCREL). The parent verifier checks the saved
object evidence. No new placement claim. Each resolver has 550 instructions
in 2691 bytes. Relative to the lower peer, 166 and 159 bytes differ.
Both have 104 differing bytes addressing identical RIP destinations and
24 addressing six equal 16-byte literal loads at alternate locations.
Direct call fields account for 36 and 31 bytes including the common
_Unwind_Resume PLT call. Only the first upper resolver has two further
different bytes in the context adjustment. No bytes are patched or ignored.

House vector and open interest cap are inferred roles using the peer evidence.
The verifier does not prove all paths to secondary dispatch, helper equivalence,
unwind cleanup, original Rust types, or price units. Calls are treated as
returning for reachability. The unregistered resolver FDEs are candidates
for future source comparison only. Target-to-target agreement earns no
implementation bytes.

## Evidence and replay

Change types: non-ui

From repository root with Python 3.12.3, Capstone 5.0.7, pyelftools 0.32
and Linux rustc 1.95.0. No captured execution. Only the packet replay and
manifest checks are needed to reproduce the new result.

```sh
p=research/work-items/RE-007-node115-nested-risk-074-proof
python3 "$p/verify.py" >work/074-replay
diff -u "$p/offline.log" work/074-replay
(cd "$p" && sha256sum -c MANIFEST.sha256)
make doctor
make verify
python3 research/work-items/RE-007-node115-risk-oracle-scaled-value/verify.py
python3 -m unittest tests.test_risk_oracle_scaled_value_115
cargo +1.95.0 test -j2 --locked --offline --manifest-path src/node115-risk-oracle-scaled-value/Cargo.toml
```

Test results and proof of change are in the offline log for the new binding.
Controls reject the other context layout, the adjacent table entry and
a flipped low bit of the actual oracle RELATIVE addend in memory after
digest verification. The baseline doctor reported analysis ready and
exact rebuild unavailable. Baseline verify exited 137 during verify_packets
on one attempt and passed on retry (16,181 manifests). Existing parent
verification passed, as did five Python tests and one Rust test.
