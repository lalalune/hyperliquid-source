RE-015 / 3921: info reply selector and the payload destructors below it
=======================================================================

- Component: info-api (20 FDEs, 10,622 B); foundation with a dependency tag (4 FDEs, 1,532 B of generic alloc and
  serde code)
- Target: Linux x86-64 node 115, SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
- Claim: 24 complete FDEs (12,154 B) match outside their relocation fields: 10,977 B raw-equal, 1,384 B relocation
  fields, 0 other differences. No progress gate is requested.

The selector 0x2f00c30..0x2f018b9 (3,209 B) takes an info reply by value, branches through a 55-entry jump table to one
arm per reply type, calls the JSON serializer of that type, and drops the payload on every path. The harness in
`harness/` is a library crate `info_reply` (the selector, `json`, and the payload types) and a binary `mybin` that
calls it.

| FDE | Function (harness name) | Bytes | Before |
| --- | --- | ---: | --- |
| 0x2f00c30 | `InfoResponse::reply` | 3,209 | not registered |
| 0x2ee93d0 | drop `Option<PerpDex>`, one row of the PerpDexs reply | 2,134 | not registered |
| 0x2f03390 | drop `Box<WebData2>` | 1,299 | not registered |
| 0x2f03d80 | drop `Map<u64, Twap>` | 484 | not registered |
| 0x2ee1800 | `VecDeque<T>::drop` (rust-alloc) | 478 | not registered |
| 0x2eac810 | serde_core `Serializer::collect_seq` (vendored-crates) | 464 | not registered |
| 0x2ee9c30, 0x2f03f70 | drop `SpotClearinghouse` (shared copy, selector unit copy) | 424 + 424 | not registered |
| 0x2ee8150 | drop `DexState` | 345 | not registered |
| 0x2eeaa80 | `Vec<T>::drop`, sub-account rows (rust-alloc) | 327 | not registered |
| 0x2f02c50 | drop `SpotMeta` | 275 | not registered |
| 0x2ee1bb0 | `VecDeque<T>::drop` (rust-alloc) | 263 | not registered |
| 0x2f02240 | drop `Option<SettledOutcome>` | 259 | not registered |
| 0x2f03ca0 | drop `Vec<VaultSummary>` | 219 | not registered |
| 0x2ee7e50, 0x2f02b70 | drop `PerpMeta` (shared copy, selector unit copy) | 215 + 215 | not registered |
| 0x2f025a0 | drop `Option<Vec<SubAccount2>>` | 206 | not registered |
| 0x2ee8750 | drop `DeployState` | 194 | not registered |
| 0x2ee8360 | drop `SubAccount2` | 181 | not registered |
| 0x2f02990 | drop `WebData3` | 173 | not registered |
| 0x2ee82b0 | drop `SubAccount` | 161 | not registered |
| 0x2f03c20 | drop `Vec<SpotContext>` | 120 | unmatched rayon candidate, replaced |
| 0x2ee8420 | drop `VaultSummary` | 45 | not registered |
| 0x2f02b40 | drop `BoleUser` | 40 | not registered |

The replaced row came from RE-002-i3929-harness-same-extent-census. It credited no match and named a crate that the
callers do not support.

Observed
--------

- The relocation at 0x64e8930 holds 0x2f00c30. The only reference to that slot is the indirect call at 0x2e404cb in
  0x2e3ed10, the function that also calls the info service future destructor 0x29ebca0 (RE-015 service future drops).
- The jump table of the selector (node 0x642598) has the same 55 offsets as the table in the linked harness binary.
- verify.py rebuilds the harness and walks both call trees together from the selector. For each rebuilt function whose
  node FDE matches, it follows every relocation to a rebuilt function and to the node address the node code uses there.
  Across the walk each rebuilt function (symbol and codegen unit) meets exactly one node address. 98 functions are
  reached with equal code. 74 of them are not claimed here because other packets already register them, for
  example 0x2f02e20 (drop `Vec<OpenOrder>`) and 0x2eea880 (its `Vec<T>::drop`), matched by the RE-002 harness
  rematches; 0x2f02350, 0x2f02540 and 0x2f027b0 (drop of the optional settled question, sub-accounts and
  priority auction replies), registered as rust-core drop glue with layout-only types;
  0x2f02470 (drop of the PerpDexs vector), the reply serializers 0x2ef4640..0x2f003b0 from the JSON
  response waves, and HeaderMap and btree code.
- Within the claimed records each symbol has one address and each address one symbol, and the allocator and unwinder
  calls land on 0x64df4a0 (`_rjem_sdallocx` slot) and 0x63f0a50 (`_Unwind_Resume`).
- ThinLTO puts the selector and its local destructors in one codegen unit and the shared (`.llvm.`) copies in another.
  The node has the same split: 0x2ee7e50 and 0x2f02b70 are two copies of one destructor, as are 0x2ee9c30 and
  0x2f03f70.

Inferred or unresolved
----------------------

- Names of types, fields and reply kinds are those of the harness and are inferred. A destructor shows which fields own
  memory, their offsets and the order they are freed, not what they mean.
- 63 reached functions differ, so the walk stops there: most reply serializers (the harness serializes each payload as
  one opaque number), and the destructors of the ValidatorL1Votes and OutcomeTemplates rows, which use the stand-in
  `Heavy<..>`. Those layouts are not claimed.
- Some claimed code also appears elsewhere: 0x230dec0, 0x29ef6b0 and 0x2c9e710 have the code of 0x2f02b70, and
  0x29e7c40 that of 0x2f027b0. They are called from other functions and are not claimed.
- PerpDex row (0x110 B as an Option): name and full name strings at 0x00 and 0x18, string-keyed maps with 8-byte
  values at 0x30, 0x70, 0x90 and 0xb0, a u64-keyed map of trees at 0x50, then 64 plain bytes. All four string maps
  share one tree iterator (0x2f0a890) with the dex limits map, so they hold one value type; f64 is a guess.
- Field order follows the natural rustc layout. Plain `[u64; N]` stand-ins sort after fields with a niche, so where the
  node keeps a plain head first, the harness nests it with an `Option` field (`UserState`, `GasAuction`).

Reproduce
---------

Requires rustc 1.95.0 on Linux x86-64 and binutils nm. The harness builds offline. No captured code is executed.

    (cd research/work-items/RE-015-node115-info-api-response-selector && sha256sum -c MANIFEST.sha256)
    python3 research/work-items/RE-015-node115-info-api-response-selector/verify.py --rebuild --self-test
    python3 -m unittest tests.test_info_api_response_selector_115 -v
