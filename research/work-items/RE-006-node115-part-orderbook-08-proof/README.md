# RE-006 #3915 · Wide midpoint quantity selection in two #115 callers

Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 7f21f18d2f99514a8d8d5c84635931ecb883bada. Worker part-orderbook-08.

## Scope and changes

The dependency-free no_std crate src/node115-mid-market-plan previously
accepted side and size separately. Its lib.rs handles time, rounding, ticks
and active fields. tests/contract.rs checks those with calendar and price
fixtures. The orderbook crate reexports it and action-dispatch vault
withdrawal consumes the existing API. No dependency or consumer changes.

The four RE-006-i3915-mid-builders bodies already have 1006/1006 raw
bytes each in the base catalogue. Neither wide caller has a registered
whole body there. RE-014-mid-market-order-builder-115 lists their xrefs.
RE-001-node115-loc-edge-54dc806 and its 54dbf96 peer establish the
impl_global.rs line 736 location edges. Here WideOrder::from_quantity
adds the product decision and conversion at those callers. WideOrder::plan
feeds the resulting pair of arguments into the existing wide plan.
The contract test checks both paths through limit selection, signed
extremes, product failures and a binary64 rounding boundary.

## Observations

The two 2152-byte FDEs differ at 154 raw bytes without masking. The
verifier parses .eh_frame, decodes each caller and builder to its end,
checks internal immediate jump boundaries and selected CFG edges. See
offline.log for bytes, disassembly, hashes and direct helper extents.

| Caller | Mode byte from state | Product failure | Scale entry | E8 site | Wide builder |
| --- | --- | --- | --- | --- | --- |
| 0x54dc210 | +0xb9a | 0x54dc806 | 0x54dc72c | 0x54dc5de | 0x58f5450 |
| 0x54db9a0 | +0x170a | 0x54dbf96 | 0x54dbebc | 0x54dbd6e | 0x58f5840 |

Offsets relative to either caller follow. Entry +0x11 saves R8 in R14.
The +0x33 bypass joins +0x29f. On the checked path +0x231..+0x261
forms unsigned magnitude and multiplies by the qword at +0x20 of a
96-byte row. JO catches a nonzero high half, then JA excludes low halves
above 2^63−2. CMOVE selects 10^10 for mode 2 and 10^11 otherwise.
JAE includes equality. That arm calls 0x51d3200 before converting R14
to double, multiplying by the RIP-relative 0.2 and truncating to signed
integer. For every i64 the scaled value is finite and strictly inside
the observed clamp bounds. Both continuations converge through +0x307.
+0x321 preserves the adjusted quantity in R15 across 0x42320d0.
SETNS supplies CL and NEG/CMOVS supplies R8. Both builders spill these
arguments and store the byte at rsp+0xe2 and magnitude at rsp+0x38
before the recorded insert call.

## Interpretation and limits

Signed quantity, side, size and mode are inferred names. Gate presence
models the prior branch choice. None as output represents the shared
product failure edge. Input selection, time comparison, lookup success,
helper effects, insert behavior and unwinding remain outside this API.
Assume normal helper returns, SysV callee saves and default SSE rounding.
For −4 and word 2500000000 mode 2 yields side 1 and size 0 after
truncation, while mode 3 yields side 0 and size 4. At 2^63−2 with
word 1 the scaled size exceeds integer division by five by 103.

probe.rs links only the rebuilt Rust. verify.py compares its 780 results
to a static arithmetic model using the decoded thresholds and ELF
literal shared by both callers. The sign-bit corruption of that literal
must fail independently of the file digest. The log includes unplaced
ELF hex and RELA entries for the optimized probe projection and plan
adapter, including the local plan symbol and constant bytes. No target
execution, code placement, compiler identity, new byte rows or gate
credit. No masks. The model is a manual interpretation of selected
instructions and does not emulate the entire control flow.

## Replay from repository root

Initial checkout checks make doctor and make verify passed. Run with
Python 3 and the versions recorded in offline.log. The verifier invokes
rustc +1.95.0 --edition 2021 -O --emit=obj,link for the library and
probe in a temporary work directory. The two runs below reproduce
the saved output and exercise the existing fixture suite.

```sh
set -e
p=research/work-items/RE-006-node115-part-orderbook-08-proof
s=src/node115-mid-market-plan
mkdir -p work
rustfmt +1.95.0 --edition 2021 --check "$s/lib.rs" "$s/tests/contract.rs" "$p/probe.rs"
cargo +1.95.0 test --offline --locked -j2 --manifest-path "$s/Cargo.toml"
python3 "$p/verify.py" > work/wide08-replay.log
cmp "$p/offline.log" work/wide08-replay.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
```
