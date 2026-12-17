# RE-008: who owns the 152 uncompared functions listed under staking

- Component ID: staking (#3928)
- Target: Linux x86-64 hl-node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Claim status: observation for tokens and call edges, inference for owners
- Scope: 152 complete `.eh_frame` FDEs, 193,501 B. They were listed under staking because their nearest
  compared neighbour is staking. No window is registered and no gate or denominator is set here.

## Result

| Owner | Established | Inferred | Open | Bytes |
| --- | ---: | ---: | ---: | ---: |
| staking | 17 | 15 | 19 | 64,639 |
| exchange | 4 | 4 | | 30,710 |
| consensus | 2 | 4 | | 11,691 |
| alloy_consensus (crate) | | 3 | | 11,088 |
| abci | 1 | | | 6,372 |
| dex-registry | 2 | | | 4,399 |
| node-runtime | | 1 | | 3,586 |
| evm | 3 | | | 2,323 |
| l1-shared | | 2 | | 2,284 |
| assets | 1 | 1 | | 2,092 |
| vendored-crates (serde) | 1 | | | 1,444 |
| unassigned, type or field known | 9 (named-only) | | | 3,893 |
| unassigned | | | 63 | 48,980 |

So 32 functions (39,141 B) are staking on the evidence below, and 29 (75,989 B) belong to another named owner.
`ownership.tsv` has one row per function with the evidence that was found.

- **Established:** the function itself refers to a type name, field name, constant or panic path of the owner.
- **Inferred:** a caller with such evidence calls it, or the same caller also calls a function that has it. Also
  used where the owner of a named type is disputed, or where the panic paths span several components. A caller
  without a token counts only when it is a registered staking window or is itself non-open in this table.
- **Open:** none of these was found. The 19 open staking rows are leads: 13 lie in a staking code range and 6 are
  `wei` field writers or share a caller with one.

Findings that change the work list:

- `0x3c3d480` (8,082 B, validator lifecycle) and `0x36c93c0` (4,584 B) carry no staking string or path and are called
  from exchange or action-dispatch code. They stay open here although #3928 lists them as staking.
- `0x5601e50` (16,518 B) has the panic path `l1/src/exchange/end_block.rs`, as #3928 already says. Its callees
  `0x5601970`, `0x55ffc90` and `0x5600b00` go with it.
- The decoders `0x183c860`, `0x2fc35c0` and `0x4814940` (3,696 B each) read the 23-field block `Header`, a type of
  the `alloy_consensus` crate.

## Cross-check

[RE-001-node115-function-owners](../RE-001-node115-function-owners/README.md) covers the whole binary and landed while
this packet was being made. Compared with it:

- The `Header` decoders were first listed here under evm. That was an assumption and is corrected.
- `PendingWithdrawals`: it leans to bridge and marks the type as unsettled. Staking is kept here as an inference,
  because `0x36cc890` writes the fields `queue` and `user_to_total_withdrawal`.
- Serializers: it files most of them under rmp_serde or serde_json because of their callers. This packet uses the field
  names they write. Its own convention is that derived code belongs to the owner of the type.
- `0x422abf0`, `0x3c37ae0`, `0x55ffc90` and `0x5600b00`: it leans to assets because of quantity-type panic paths, which it
  notes can be inlined. This packet follows the callers.
- `0x5601e50`: it leans to abci because of the only caller. This packet follows the `end_block.rs` path, which can be
  inlined too, so the row is an inference.

## Reproduce

```sh
python3 -B research/work-items/RE-008-i3928-staking-residual-ownership-115/verify.py
python3 tools/run_tests.py --only tests/test_staking_residual_ownership_115.py
```

Python 3 with capstone. `owners.json` holds the assignments, `verify.py` derives each token and edge again from the
ELF and fails if a non-open row has none. Two controls, an absent token and an absent call edge, must be rejected.
Raw output is in `offline.log`.

## Limits

Callers are direct `call`/`jmp` and GOT-slot references. Calls through vtables or registers are not seen. The caller
scan tests every byte offset, so a chance match could add a caller to the count column; named edges were not checked at
instruction boundaries. A type name shows what a decoder reads, not which crate instantiates it. Component names for
types follow the existing registry where it is consistent, and stay unassigned where it is not.

Next: find the struct of the six `wei` rows, and the source module of `0x3c3d480`.
