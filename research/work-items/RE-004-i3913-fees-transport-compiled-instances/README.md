# RE-004 #3913, #3911: which compiled function stands behind 21 fees and 2 transport windows

Target: Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Read as data, never run.

A raw-equal body does not say which type a function was compiled for: generic code for two types can have the same bytes outside its relocation
fields, and those are read from #115. The operand content audit (RE-001-node115-operand-content-audit, `reuse.tsv`) lists 21 fees and 2 transport rows
whose body was compiled for another window. **Question:** is it the instance that #115 has at that address? Method and most of the code:
RE-011-i3917-bridge-compiled-instances.

## Result (`decisions.tsv`, `reused.tsv`)

Decided from what #115 itself has at the operands of the two places (callees, texts, constants, tables, panic Locations, followed through functions of equal code).

| Decision | Rows |
|---|---:|
| right type | 18 |
| wrong instance, replaced here | 3 |
| wrong instance, not replaced yet | 2 |

**Replaced, 450 bytes: 0x2923ef0 0x4227fe0 0x5b07dc0** (`placed.bin`, `rows.json`; the old row is kept whole in `prior_candidate`, owner unchanged). #115 has
`<NonceSet as Deserialize>::deserialize` from one number there (serde `U8Deserializer`, error of rmp_serde): the visitor at +43 says "tuple struct NonceSetDe". The rows carried the
body of the same function for the fee rate table ("tuple struct FeeRateMapSerde", 0x2766800 0x54979e0 0x36a54a0).

- **The type is confirmed:** the body compiled for `NonceSet` equals #115 at the operand +43, the body compiled for the fee rate table does not. The latter equals #115 in all
  operands at its own three windows, so the difference is not made by the build.
- All 5 operands of each window are equal. Below them 42 functions of equal code were met; 6 places are not equal: five times only the name of an allocator function is known, and
  `<f64 as Display>::fmt` has 50 bytes here and 52 in #115 (met twice).
- Open: a set of nonces is not obviously a fees type. The owner of the rows was not changed here.

**Wrong instance, not replaced yet:**

- 0x1d935a0: #115 drops an optional map from address to an 8-byte value there (field `extraDestinationFractions` of the fee schedule, read by 0x1e41c80); the row's body drops an optional
  set of 32-byte keys. In #115 the map's drop (0x2474d20) frees nodes of 0x140 bytes = 11 x (20 + 8) and links; the old one (0x2474870) nodes of 0x170 = 11 x 32 and links.
- 0x2d4e520: #115 writes a report line of a label and a query there ("Registering request", keys `after_round` and `until_block_hash`; caller 0x24240b0); the row's body writes a total of three
  numbers.

**Right type, 18 rows.** "Right type" compares two places of #115: the type the row stands for is the one of its operands in #115. 16 of the 18 have a compiled function of that type here, all with an equal
unwind record:

| Rows | Type | Operands of the compiled function |
|---|---|---|
| 0x2758990 0x3675190 0x4d77470 | (s, r) of scaled and raw volume, for rmp_serde | the key texts are equal; not equal: the rmp writers of text and numbers, compiled into other bodies (4, 2 and 6 operands) |
| 0x2899120 0x3675070 0x4d763d0 | (a, c) of added and crossed volume, for rmp_serde | the same (4, 2, 6) |
| 0x2bb4720 0x3692e10 | (b, s) of bought and sold volume, for rmp_serde | the same (4, 2) |
| 0x2bae250 0x2bae5b0 0x2bc5410 | the record w, u, C, P (two writers) and the record r, b, for rmp_serde | keys equal; rmp writers of other bodies (4, 8, 2) |
| 0x44a1fc0 | the record r, b, for rmp_serde | all 14 equal |
| 0x2766180 0x36a4b50 | stake discount tier, for rmp_serde | all 9 equal; #115 has no operand that tells the row and its source copy apart |
| 0x47614a0 | field names of `AlertConfig` from bytes | no operand; two equal copies in #115, cannot be told apart |
| 0x4daa060 | map of referral code to address, one entry of a report | its only operand calls a writer of another size (0x52d1910 has 1,629 bytes) |
| 0x3674da0 0x4d766d0 | (a, c) for serde_json, indented text | **not compiled here.** This harness gives 695 bytes, #115 has 720. RE-002-i3929-p12-trading-state-rematch has the body for this type, from serde_json 1.0.154 |

No row of these 18 was changed.

## The 46 fields of RE-004-node115-agy-fees-relocation-fields (`fields46.tsv`)

That packet says where the fields point, not what the compiled operands referred to. `fields46.py` collects it and compares the constants with #115 again:

| Rows | Fields | Compiled content |
|---|---:|---|
| 0x1803930 0x180c300 0x2f880f0 0x2f910b0 0x47dacb0 0x47e3ab0 | 12 | equal texts "struct MmFees with 2 elements" and "struct StakeDiscount with 2 elements" (RE-004-i3913-fees-more-names) |
| 0x2923ef0 0x4227fe0 0x5b07dc0 | 15 | all equal (this packet) |
| 0x2ed6590 | 15 | 6 equal constants, 4 callees with an equal body, 5 where only the imported or allocator name is known (RE-015-i3921-functions-r3d-115) |
| 0x3674670 | 4 | **open**: a Location in `l1/src/qtys/impl_ntl.rs`; the row's body needs an LLVM option, a plain build is being worked on elsewhere |

## Files and commands

- `build.sh OUT HARNESS UNITS`: `harness/encode`, `decode`, `drops`, `json`, `report`, rustc 1.95.0, offline, vendored libraries unedited, no flag except v0 symbol names; serde_json 1.0.152, rmp 0.8.14.
- `capture.py`, `judge.py`: compiled operands with content, and the comparison with #115; every operand is judged down to the last callee below it by itself.
- `instances.py --check` computes all tables again from `graph.json.xz`; `--self-test` runs the controls; `--apply` writes the rows (inside `work/four/land.sh` only).
- `fields46.py --check`, `offline.log`, `MANIFEST.sha256`; test `tests/test_fees_transport_compiled_instances_115.py`.

Limits: field names and record names of the harness are chosen here, except where a text of #115 shows them. The bytes in the relocation fields of `placed.bin` are read from #115; each of them has a compiled
operand that was found equal. "Equal" says nothing about the owner of a function.
