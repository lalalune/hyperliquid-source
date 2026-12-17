# RE-011 #3918 HyperEVM position market admission in snapshot dispatch

Component evm, Linux x86-64 node #115
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Reference 9e969ac20cbab58b5eb89b0c2060b0d2a41bca87.

## Reproduce

At repository root with the logged tools and locked offline dependencies

```sh
q=research/work-items/RE-011-i3918-precompile-routing/position-market-admission
bash "$q/replay.sh" >work/position-market.log && diff -u "$q/offline.log" work/position-market.log
(cd "$q" && sha256sum -c MANIFEST.sha256)
```

Copy this packet onto the reference and run bash "$q/check.sh" for
before.log (stdout through the debug mismatch assertion).

## Evidence

Change types: non-ui
Test results: per profile 477804 position cases, 207118 price controls, prior dispatcher/tree checks and 43 cargo tests in debug and release.
Proof of change: the reference forwarded all 477804 requests with 473906 mismatches. After admission 3898 handoffs remain with zero mismatches.
Runtime logs: before.log and offline.log. Only independent Rust ran. The replay checks the target SHA before extracting vectors.

offline.log includes readelf FDEs, relocations and raw GNU objdump
slices at ELF VAs. Code offsets are VA-4096, table offsets VA-8192.
See position-inputs for the callback preflight, tuple and error paths.
Dispatch slots 0x646e4f8 and 0x646e518 reach calls at 0x38e139a
and 0x38e44d2. Both pass state+8 and state+16 contents, address
pointer and zero-extended asset to 0x38bebf0..0x38bee7b.

The helper multiplies by 0xd1b71759 and shifts 45 for the group.
The unsigned check at 0x38bec2c precedes the row stride 0x510.
On group miss the stored 0x156 differs from 0x1a2 at 0x38bed4e,
leading through cleanup to 0x38beda4. Otherwise 0x38bec58 subtracts
the quotient times 10000 from the asset via the following sub.
The row+16 length check at 0x38bec63 sends missing markets directly
to 0x38beda4. That block formats tag 100 and the original asset,
then returns tag 2 at +28. Both callers propagate the error triple
before output charging. The two signed table offsets and literal
0x4481ef are extracted as in perp-price-rows.

## Implementation and comparison

src/evm/src/precompiles.rs shares observed price and position guards.
Only the position branch continues to the external callback before
the price vector. The probe compares callback arguments and invocation,
including absent or corrupt pointers, truncated lengths, gas and
length boundaries, invalid padding, both widths, all IDs through
65536 and sampled large quotient transitions. The oracle uses
instruction operands and row limits at three synthetic addresses.
Price controls are unchanged. The older tree oracle runs from a
temporary copy excluding the four newly guarded keys from unconditional
forwarding checks.

## Results and limitations

Group, market and user map names are inferred. Missing required bytes
yield Unavailable. Assume immutable state and normally returning cleanup.
Fifteen keys still forward unconditionally after disabled checks and two
position keys still need the provider for admitted markets. No compiled
comparison, mask, registration or gate claimed. Next trace the lookup
at 0x38bec8b and the indirect result producer via 0x64e7b48.
