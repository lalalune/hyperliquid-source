# RE-004 #3908 · Both perpetual notional gates and the price handoff

Assets, Linux x86-64 node #115,
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base d2a9f5325eca8e4de3f8052f016d8cc60d7b3fe5. MIT. Independent Rust.
Captured executable read only. All runs use synthetic values.

## Reproduce

From root with work/ present, rustc 1.95.0 and Capstone

```sh
D=research/work-items/RE-004-i3908-spot-meta-and-px-diff/perp-notional-gates
python3 -B "$D/prove.py" >work/notional.log
cmp work/notional.log "$D/offline.log"
cargo test --locked --offline --manifest-path src/node115-assets/Cargo.toml
(cd "$D" && sha256sum -c MANIFEST.sha256)
```

## Evidence

Change types: non-ui
Runtime logs: offline.log records commands, versions, target and compiler
bytes, addresses, symbols, relocation table, input and output hashes.
Test results: tests.log records 28 passing assets tests with checkout root
shortened. Proof of change: prior RE-010-node115-order-group-admission/
notional-images captured the result semantics. Neither body was registered
in the 78,950-window base. This packet supplies both complete compiler
comparisons and links the new assets grid conversion to the price and
quantity operations via src/node115-assets/src/perp_notional.rs.

| Caller VA | Relative-price call | Notional call | .eh_frame range, end exclusive | Raw equal |
| --- | --- | --- | --- | --- |
| 0x28946b0 | 0x2894ca3 | 0x2894d54 | 0x276d0f0..0x276d1cf | 207/223 |
| 0x517a670 | 0x517ac6d | 0x517ad1b | 0x5b00f70..0x5b0104f | 208/223 |
| 0x517b760 | 0x517bd5d | 0x517be0b | same second body | shared |

See ../perp-wire-grid/offline.log for complete caller disassembly and
../relative-perp-native for both relative price comparisons. After account
checks, trigger validation precedes the zero-lots bypass. At 0x2894bb8
the inclusive maximum is 10^15. The divisor at 0x2894bd2 must leave zero
remainder. The market path loads binary64 0.1 from 0x4593e0. Ask advances
the reduced price, bid floors the increased price. The larger of this
bound and limit becomes operand +8. Operand +0 instead takes the largest
of limit, reference and oracle. The caller writes asset, lots, weight and
20 owner bytes at +16/+24/+32/+40.

## Implementation and comparison

Controller candidates in placements.json share one gate.hex compiler
section at offset zero. First-party assets, 446 target bytes, 223 unique
source bytes. No masks beyond placing compiler relocations. At +120 the
GOTPCREL operand addresses 0x64e4e88, whose RELATIVE entry selects
0x3d19870. PC32 operands at +162/+170/+190 reference 40 verified bytes
of constants. Both placed results agree completely. Each body rejects
223 single-bit changes (including nonzero relocation addends) and four
wrong destinations. A preliminary 220-byte build merged result stores.
A 223-byte alternative reordered loads and still differed outside the
relocations. gate.rs loads asset, factor, effective price then owner
before multiplying and uses the observed 112-byte result extent and
success niche. Unused enum variants only constrain layout.

Two builds compare object and rlib within each temporary directory.
The rlib hash varied between temporary roots. Only the stable object
digest is recorded. The linked Rust executable is checked independently
against the same section including the local test tier binding and data.
The callee gets Some(owner), asset and factor. First overflow or product
above floor(u64::MAX/10) suppresses lookup (0x6d). Second overflow still
calls the helper. Exceeding 2^63-2 or the returned cap gives 0x6c with
the cap converted to binary64 and divided by one million. Success is 0x1a2.

## Limits

9,441 cases include 1,401 direct arithmetic controls (including synthetic
operand combinations outside caller invariants) and 8,040 trigger rows
through grid conversion, tick validation and side-dependent bounds.
The oracle uses unbounded products and exact ratios of shifted binary64
prices. The native-layout gate and portable checks agree on call count,
status and payload. Only compiled Rust runs. Tier outputs are injected.
No claim for full caller identity, account admission, selector decoding,
padding, metadata construction or a full gate. Next compare 0x3d19870
through its first-tier lookup and address-dependent weight.
