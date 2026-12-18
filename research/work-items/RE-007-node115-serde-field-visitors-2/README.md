# RE-007-node115-serde-field-visitors-2: 29 more serde field visitors, 14,685 bytes

- Components: exchange, risk, abci, action-wire, dex-registry, l1-shared, foundation. Issue: #3916.
- Target: Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
  Addresses are ELF virtual addresses.
- Claim status: observation for bytes, keys and bindings; inference for source form. No gate change.

## Result

29 field visitors that had no window match a clean Rust build (rustc 1.95.0, opt-level 3, overflow checks, one codegen unit):
no byte differs outside the relocation fields, and 14,534 of 14,685 bytes are raw-equal. No operand was placed.

| Component | Type | Functions | Bytes |
| --- | --- | ---: | ---: |
| exchange | `BolePool` | 8 | 6,305 |
| exchange | `Locus` | 3 | 1,083 |
| exchange | `ExchangeMisc` | 3 | 768 |
| risk | `Oracle` | 3 | 1,287 |
| abci | `HashSignatureTracker` | 3 | 1,662 |
| action-wire | `DelayedAction` | 3 | 1,410 |
| dex-registry | `Hip3BackstopLiquidatorParams` | 3 | 1,074 |
| l1-shared | `MultiSigVecData` | 1 | 686 |
| foundation | `BugAlertAck` | 1 | 247 |
| foundation | `Ignore` | 1 | 163 |

Owners are the reviewed type owners of the RE-001 ownership table. The bodies are in [harness/src/lib.rs](harness/src/lib.rs).
Several targets are copies of one body from different codegen units.

## What differs from the first packet

[RE-007-node115-serde-field-visitors](../RE-007-node115-serde-field-visitors/README.md) matched public visitors. These need three other source forms:

- Private visitors reached by a reader that passes a `u32` length (`read_*` in the harness). The target tests only the low 32 bits of the
  length and does not return the result pointer. 21 functions.
- One arm per alias (`b"e" => .., b"enabled" => ..`) instead of one or-pattern. The or-pattern compiles to other bytes. `BolePool`, 3 functions.
- Arms ordered by key length, shorter keys first: the `BolePool` string visitors, 5 functions.

Which serde_derive output gives these forms is not shown here; the harness only reproduces the bytes.

## Evidence

`verify.py` binds all 38 relocations (jump tables, entry by entry), checks one call site per function and rejects 125 corrupted inputs.
For 26 functions the caller loads `struct <Type> with N elements`, and N equals the number of field indices of the visitor. The three
`HashSignatureTracker` visitors are named from their key list, which equals the list of the `HashSignatureTracker` visitors in the first packet.
[offline.log](offline.log) is the output of `verify.py`.

```sh
python3 research/work-items/RE-007-node115-serde-field-visitors-2/verify.py --rebuild
```

## Not registered

[leads.log](leads.log) lists 22 more visitors that match the same recipes but whose caller loads no type name with the right element
count, so their owner is not shown, and one family of five 155-byte visitors that no build reproduces yet.

Three `Hyperliquidity` visitors that also match, 0x182a000, 0x2fafdd0 and 0x48034e0 (333 B each), were dropped after exchange-p01
registered the same windows first.
