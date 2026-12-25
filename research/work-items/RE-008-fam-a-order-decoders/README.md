# RE-008 · Order, TWAP, precompile and order-wire decoders of node #115

Target: Linux x86-64 `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Question: which record definitions make `#[derive(Deserialize)]` produce the
node's large decoders for 21 named records (210 functions, 1,188,786 bytes)?
Issues: orderbook #3915, action-wire #3912, evm #3918, exchange #3919, abci #3923.

## Result

150 complete functions, 648,181 bytes, 605,584 raw-equal, from 47 compiled bodies.

| Component | Record | Functions | Bytes |
|---|---|---:|---:|
| action-wire | TwapOrderAction | 5 of 5 | 20,557 |
| action-wire | ModifyAction | 4 of 5 | 18,566 |
| evm | ReadPrecompileInput | 2 of 2 | 6,594 |
| evm | ReadPrecompileResult | 2 of 2 | 5,730 |
| exchange | Exchange | 1 of 8 | 1,442 |
| orderbook | BookOrder | 16 of 16 | 96,284 |
| orderbook | OrderCore | 12 of 16 | 64,452 |
| orderbook | Book | 6 of 16 | 61,700 |
| orderbook | TrailingStopOrder | 16 of 16 | 57,620 |
| orderbook | WaitingTwap | 16 of 16 | 56,556 |
| orderbook | TriggerOrder | 16 of 16 | 49,398 |
| orderbook | TwapSchedule | 15 of 16 | 49,119 |
| orderbook | OrderWireSerde | 5 of 5 | 42,432 |
| orderbook | Slab | 12 of 16 | 40,178 |
| orderbook | TwapWireSerde | 5 of 5 | 32,117 |
| orderbook | PerpData | 7 of 8 | 23,449 |
| orderbook | ModifyWire | 4 of 5 | 14,883 |
| orderbook | TwapState | 6 of 16 | 7,104 |

## What the target shows

- Order, TWAP and trigger wires are read as text records and then converted by a
  fallible `try_from`: 0x3b83d70 converts the order and calls the text parser
  0x3be4ba0 for price and size. Its error has at least 0x1a2 kinds.
- `reduceOnly`, `randomize`, `cloid`, `details`, `grouping` and the order
  action's `builder` may be missing from sequences; the length errors
  name only the other positions.
- A priority rate in the grouping is refused above 100,000,000 (0x241c160).
- Resting orders: `priority_rate` is an optional `PriorityRate`; `tif` must be
  present in sequences. Both side maps of `PerpData` have defaults.
- The market's asset, size and price types are `Copy`. Without that bound the
  compiler treats their locals as possibly droppable, and the JSON and map
  decoders differ from the target in field order and size.
- The four 0x1aeb readers listed under Slab (0x2f49330, 0x2f74830, 0x47ad9e0,
  0x47bdd50) are the `BookOrders` newtype reader with the Slab map reader
  inlined; they equal `deserialize_newtype_struct::<BookOrders>` of this build.
  `plan.json` accepts that name for them (`also`). The 0x1a78 copies are the
  Slab reader itself, called twice from each 0x361f Book reader.
- `Book.last_trade_px` is a required `Px`, not an option: its sequence element
  decoder 0x3b6da90 expects `tuple struct Px` and tests the value against zero,
  and the map reader has a missing-field error for it. With that, the sequence
  readers 0x2fac6e0 and 0x2fad290 differ only in the linker's TLS rewrite
  (next point).
- The 0xba6 Book readers load the `RandomState` key cache of the default
  `cloid_tracker` with `mov r13, [rip+x@GOTTPOFF]`; the static link rewrote it
  to `mov r13, imm32` (initial-exec to local-exec). The census accepts exactly
  that rewrite through the registry's own rule (`gottpoff-ie-le` in
  `tools/byte_progress.py`, the rule RE-012-node115-tcp-write-polls/replay.py
  applies), records it on the relocation as `relaxation`, and `--verify` flips
  each of the three rewritten bytes on both sides as a corruption control.
- Book user states are rows of 0x70 bytes (`user_states` drop 0x458e360), so the
  in-memory `BookUserState` is 0x58 bytes. Its drop 0x452c1b0 frees a set, a
  vector of 8-byte items and a map of 224-byte rows, the size of
  `(Oid, UntriggeredOrder)`, and leaves one 8-byte word. With a 0x58-byte state
  the four 0x366e MessagePack readers equal the target. The conversion from
  `UserStateSerde` (inlined in 0x3157750) is not reconstructed; `book.rs` keeps
  only the layout and no function of that conversion is credited.
- A duration is accepted in `0.0..infinity` (0x2787b70 and inline in 0x184a3e0).

## Method and limits

`state/` and `wires/` are two small programs whose types were written from the
target's field names, length errors, store offsets and callees, starting from
the types of RE-008, RE-010 and RE-002-node115-deps-wave-content. Both are built
with rustc 1.95.0, ThinLTO and 16 codegen units. `census.py` keeps a function only if it covers
a complete unwind range, equals the target outside relocated four-byte fields
(and the exact three-byte TLS rewrite described above, two Book functions),
names the claimed record in its symbol, and every relocated field leads to the
same kind of object, with equal constants and jump tables. Calls are checked
to reach a function start; their identity is not proven. One compiled body is
used for every copy that equals it. The wire decoders are instances of serde's
private `ContentDeserializer::deserialize_struct` with the record's derived
visitor inlined; they are attributed to the record's owner. Type names not
found in the target, the error type's payload, and the nested types the
Book readers call (whose bodies are not compared), are stand-ins. The converters and
the text parser in `wires/` only fix call shapes and are not credited.

The 0x3f..0x41 JSON copies come from `build.sh second`: as in RE-010, two extra
functions that drop `io::Error` change how the `serde_json` error-code drop is inlined.

Not matched: the rest of the 210 functions, counted in `census.json`.
What was tried, for the next attempt:

- Codegen units 1, 4, 8 and 32 (state harness): no function matched that the
  16-unit build does not already match; most remaining differences are inlining.
- `TwapState` (0x1b7d, 0x1126, 0x1175): the target calls the 0x11-byte
  `Time` MessagePack thunk 0x269ee20 at one site and inlines it at another,
  and calls the JSON time reader 0x1e3e040 directly. An out-of-line `Time`
  reader (`#[inline(never)]`) moved the MessagePack copy from 0x1b89 to 0x1b0f
  and did not help; it was not kept. The JSON copies still differ where the
  nested `TwapSchedule` value is kept in pieces (0x1e99906).
- `Book`: the remaining readers are the 0x361f MessagePack readers, which call
  the Slab reader 0x17ef280 twice (the `BookOrders` wrapper inlined into Book;
  no unit count did that), the JSON readers 0x341e and 0x34ae (one extra
  0x110-byte vector free that the target shares with another path), and 0xdc,
  the variant whose first field fails inline.
- `UserStates`: field order is `user_to_state`, `users_with_positions`,
  `check_all_users_for_liquidatables`, `asset_to_oi_szi`, `open_order_tracker`,
  `ar` (from the sequence reader's callees). The target inlines one
  `BTreeSet<User>` drop (via `dying_next` 0x2447f90); this build calls it twice.
- `OrderCore` JSON (0x1da6, 0x1e00): two bytes off at one drop-flag test
  (`test al, r15b` against `and al, r15b; cmp al, 1`), at 0x1d42.
- `OrderAction` (0x1028, 0x14e6): the grouping check is evaluated as
  `tag != 3 || rate < 100000001` and kept in a register; writing it the other
  way round does not change the build.
- `ModifyWire` 0xb06, `ModifyAction` 0xea0, `PerpData` 0x3d3 and
  `TwapSchedule` 0x494 are copies with a different inlining of one helper.
- `Locus` is built (`state/l/src/locus.rs`) and its layout equals the node's,
  but none of its 8 readers matches yet; see below. `Exchange` is not built.
- The JSON-RPC `Request` (0x1f1ce50) is a dependency type and is not in the
  plan; the draft in `state/l/src/family.rs` is 0x1f bytes longer.

## Locus and Exchange

[`state-fields/fields.py`](state-fields/fields.py) reads the element decoders
of the two MessagePack-bytes sequence readers (Locus 0x2fc21d0, Exchange
0x2fe66b0) and writes [`state-fields/fields.tsv`](state-fields/fields.tsv): for
each element its box offset (from RE-008-locus-msc-fields-115 and
RE-008-abci-state-fields-115), the call site and decoder, the type name the
decoder gives serde's `Expected` (`struct BolePool`, `tuple struct Px`, ...),
and whether a missing element is an `invalid_length` error. That element k is
the k-th listed call site is inferred from their order and from those error
indices. The Locus result agrees with the missing-field errors of its map
reader 0x1ac8460: only `uaR` and `msc` have defaults.

Locus (`state/l/src/locus.rs`, 0xba0 bytes): `ctx` Context, `cls`
`Clearinghouses` (a vector of 0x510-byte `Clearinghouse`, 19 elements), `scl`
SpotClearinghouse, `ftr` FeeTracker, `ust` a sequenced map of `UserState`
(0x60-byte entries, values without drop glue), `chn` enum Chain, `pdl` bool,
`uaR` map from user to a sequence of items (0x30-byte rows; the drop 0x30152f0
is assigned to `uaR` because `vlt` is the map with 0xd0-byte rows), `blp` BolePool (22
elements, taken from RE-008-alt-state-type-decoders), `qus` a set of addresses,
`ctr` ExchangeCounters, `uac` a sequenced map with 0xe8-byte entries and plain
0xc8-byte values, `vlt` map with 0xd0-byte rows whose values have drop glue (drop 0x30336a0; the
byte at row +0xb7 is read in RE-008-move-token-leg-115),
`hcm` Hip3CrossMarginTradingMode, `pmu` u64, `msc` LocusMisc (defaults, `apw`
0.4). With these sizes the compiler places all 16 fields at the node's box
offsets; `cargo check --features sizes` in `state/` asserts every offset and
size. The `Clearinghouse`, `ust` value, `uac` value and `vlt` value are
stand-ins of the right size and drop shape. The 0.4 default of `apw` is kept by
a transparent `Apw` newtype; a hand-written `Default` for `LocusMisc` instead
added a 0x40-byte stack slot to the sequence reader.

State of the Locus readers in this build: the sequence reader 0x2fc21d0 has the
same length (0x13e6) and 88 differing bytes, all in the `msc` element and its
default (which of the three flags is kept in a register, and the order of the
deque's `head` and `len` slots). A container-level `#[serde(default)]` on
`LocusMisc` instead of field defaults gave the same 16 differing blocks; it was
not kept. The MessagePack readers are 0x5c62 bytes
against 0x5c5d and 0x5cfa, the JSON readers 0x4885 against 0x4581 and 0x453e.
0xe1 (0x4814850) and 0x2e7 (0x183c570) are sequence readers in which the first
one or three element decoders are inlined and fail on a byte; they depend on
where the compiler inlines.

Exchange (59 elements, all types in `fields.tsv`): `locus` Locus,
`perp_dexs` tuple struct PerpDexs, `spot_books` tuple struct Books, six
`BucketGuard` fields, `last_hlp_cancel_time`, `post_only_until_time` and `lvt`
are `Time`, `scheduled_freeze_height`, `hlp_start_of_day_account_value`, the
three gas auctions, `partial_liquidation_cooldown` and `pmi` are options,
`initial_usdc_evm_system_balance` is `Wei`, `lhvt` and `advt` are
`HashSignatureTracker`, `msc` is `ExchangeMisc`. Elements 29, 32, 36 and 43 to
55 and 57 have defaults. The largest Exchange readers are the MessagePack map
readers 0x1850600 and 0x4827e70 (60,709 bytes each) and 0x2fd7260 (62,530
bytes), called from 0x199ce60, 0x49da420 and 0x32caf70; they begin with the
`locus` key and call the Locus readers 0x1ac8460, 0x49abeb0 and 0x332c430. The
JSON readers 0x1f2bd40 and 0x40908e0 call map readers of 77,343 and 77,663
bytes (0x1d7f620, 0x3efb050).

### Exchange layout

The node has two forms of `Exchange` ([`state-fields/runtime.py`](state-fields/runtime.py),
log [`runtime.txt`](state-fields/runtime.txt)):

- The readers build a value of 0x27a8 bytes. The map reader 0x1850600 copies
  the `HyperEvm` reader's 0xbb8-byte value to +0x1108. It stores every field
  placed after `hyper_evm` 0x1b20 lower than the offsets of the abci hash
  builder: `partial_liquidation_cooldown` at +0x1cc0 against 0x37e0, the flags
  at +0x278c..+0x278f, and `pmi` at +0x2790. `pmi` is an option of a 20-byte
  value (stores up to +0x27a5).
- 0x3c13610 frees such a boxed value (size 0x27a8) and boxes the result of
  0x3c2e860 in 0x42c8 bytes. 0x3c2e860 is the value the node keeps and the abci
  hash builder reads. It passes the read `HyperEvm` (+0x1108) to 0x434b9f0 and
  copies the 0x26d8-byte result to +0x1108.
- 0x434b9f0 builds the in-memory HyperEVM state. It calls 0x38b3830 and
  0x44681e0 (labelled in the catalogue as preparing an EVM home and restoring
  an EVM checkpoint), copies 0x1b20 bytes of the restored database into a
  0x1b40-byte head, and places the read block and the two block contexts
  (0x378, 0x3b0 and 0x3b0 bytes from +0x0, +0x388 and +0x738 of the read
  value) at +0x1b40, +0x1ec8 and +0x2278. The read form keeps only a marker for
  the database (`EvmDbSerde::NoEvmDb` in RE-008-alt-state-type-decoders), which
  explains the 0x1b20 bytes.

So family C's 0xbb8-byte `HyperEvm` is the read form, and the 0x26d8 bytes are
its in-memory form. `state/l/src/exchange.rs` declares the read `Exchange`
with its 59 elements in serde order. `cargo check --features sizes` asserts:

- its size, 0x27a8;
- a 0xbb8-byte `hyper_evm`;
- all 59 hash-builder offsets of RE-008-abci-state-fields-115 (`fields.tsv`),
  less 0x1b20 for the fields after `hyper_evm`.

They hold with rustc 1.95.0 for x86_64-unknown-linux-gnu. The compiler groups
the 8-byte-aligned fields by the size of their largest niche and keeps serde
order inside a group, and the node's offsets follow that rule:

- 11 fields whose niche is a widened option tag: `locus` ... `msc`, from 0x0.
- 3 `Option<GasAuction>` (one tag value used), from 0x3a00.
- 9 vector-backed fields, from 0x3ac0.
- 11 `L1Map`-backed fields, from 0x3f08.
- 7 fields with a `NonZeroU64` niche (bucket guards, `Hip3Limits`), from 0x4158.
- 11 fields without a niche, from 0x41e8.
- The three `Time` fields, then the four flags and `pmi`.

The offsets above are hash-builder offsets.

So the offsets also check each type's size and niche kind. Types and where they
come from:

- this crate (shared with RE-008-alt-state-type-decoders): Locus, Books,
  AgentTracker (0x168), SubAccountTracker (0x90), Bridge2 (0x1e8), Staking
  (0x80), CStaking (0x360), ErrDurGuard (0x20), TwapTracker (0x58), GasAuction,
  MultiSigTracker, Hip3Limits, ValidatorL1StreamTracker (0x40),
  Hip3BackstopLiquidatorParams (0x28), HashSignatureTracker (0xb8),
  VoteTracker (0x38, a zero-sized policy), `trackers::PerpDex` (the node's
  element drop is `drop_in_place::<trackers::PerpDex>` 0x3d90a50);
- RE-002-node115-serde-family-b: ExchangeMisc (0xf8), Hyperliquidity (0x30),
  ActionDelayer (0x78), copied into `misc.rs`, and PriorityTracker (0xb0).
  This crate's own `exch::PriorityTracker` keeps `gpc` as an option; it is 8
  bytes larger and moves the 49 fields after it by 8 (negative control,
  observed);
- RE-008-alt-state-type-decoders `votes.rs`: ValidatorL1VoteTracker (0x48),
  with a stand-in key;
- RE-002-node115-elf-json-struct-readers and RE-002-node115-elf-rmp-struct-readers
  (field names of the node's readers): ParentVaultState `{mptc, ptc}`,
  EvmUserState `{g, t, b, T}`, ScheduledCancel `{t, n}` and
  StakingLinkTracker `{user_to_staking_link2}`.

Stand-ins and inferences:

- `hyper_evm` is a 0xbb8-byte stand-in. It has a widened-tag niche (as the
  `mrb: Option<u64>` of family C's type) and maps and vectors, so that its drop
  is out of line as 0x18a8830 is. Family C's `HyperEvm` is also 0xbb8 bytes
  (checked with a `size_of` assertion on a scratch copy), but its crate's
  dependency versions conflict with this one.
- 16 bytes at hash offset 0x4278 are not read by the decoders (`pmn` uses the
  plain `u64` element decoder). The map reader writes only the first word (0)
  as their default, so they are modelled as a skipped cell around an option,
  which has no niche. Which cell type it is, is not known.
- `pmi` is `Option<User>`, from its stores.
- Defaults read from the JSON reader 0x1f2bd40:
  - `hip3_stale_mark_px_guard` is a 3,000 ms bucket guard (division by 0xbb8);
  - `hip3_no_cross` and `dex_abstraction_enabled` default to true (`cmp al, 2`
    and `cmovne` of 1);
  - `hil` defaults to mode 2, no half life, 0.0 and 1000, as family B's
    `Hip3BackstopLiquidatorParams` does, which is used;
  - `hlp_start_of_day_account_value` is an option of the integer `Ntl`
    (its reader parses an integer for `NtlPriv`);
  - `oh` is a deque whose 40-byte elements free a vector of 96-byte items
    (its drop 0x1d9e0f0, a copy of `drop_in_place::<WrapDeq40Vec96>`).
- Stand-ins are also used for the value types of `oh`, the staking link
  value, the reserve accumulator key, the vote tracker's type arguments, and
  the vote action key.

These modules are compiled only with the `sizes` or `exchange` feature; the
`state`, `second` and `wires` builds do not change. `build.sh exchange` is the
state harness that also reads `Exchange` (defaults of the defaulted elements
are ours, not read from the target). In it the short sequence reader
0x4836ba0 (1,442 bytes, the copy in which the `Locus` element is read inline
and fails on a byte) equals the target. The others do not yet: the long
sequence readers 0x2fe66b0 and 0x185f330 (0x3c96) have no counterpart in this
build, and the MessagePack map reader is 63,139 bytes against 60,709 and
62,530, the JSON map reader 74,147 against 77,343 and 77,663. The
sequence reader 0x2fe66b0 reads every element through a call and drops the
partly built value through out-of-line drops (`drop_in_place::<trackers::PerpDex>`,
`<staking::Staking>`, `<exch::SubAccountTracker>`,
`<HashSignatureTracker<AbciDigest>>`, ...), which is what a build would have
to reproduce.

## Lane A near misses (not registered)

Closest rebuilt bodies of lane-A shapes and of two open L1Map reader shapes,
with the first differences. None of them is a window. Raw output is kept in
`lane-a/`.

Four of these targets have since been matched by other packets, so this
packet registers none of them:

| #115 function | Matched by |
|---|---|
| `SettledOutcomeHistory` JSON 0x1e8c2c0 | 9d359babfa, RE-010-node115-settled-history-json-first (a small crate at 6 codegen units) |
| `SettledOutcomeHistory` MessagePack 0x18d5760 | 62c168dc30, `residual-unit-sweep` shard |
| `Level` JSON 0x1eb84c0, 0x1f21030 | 6d100236e8, `fp-orderbook` shard |
| `Slab` JSON 0x1ecbce0, 0x1f4b070 | 1242e6728e, RE-006-node115-book-json-readers |

The default state build ([`near.py`](lane-a/near.py), log
[`near.log`](lane-a/near.log)) gives these ratios on normalised instruction text:

| #115 function | #115 bytes | Rebuilt bytes | Ratio |
|---|---:|---:|---:|
| `SettledOutcomeHistory` JSON 0x1e8c2c0 | 10,509 | 10,648 | 0.9912 |
| `SettledOutcomeHistory` MessagePack 0x18d5760 | 11,458 | 11,666 | 0.6337 |
| `Level<PerpMarket>` JSON 0x1eb84c0 | 6,281 | 6,321 | 0.7055 |
| `Slab` JSON 0x1f4b070 | 4,083 | 4,121 | 0.9936 |

- `SettledOutcomeHistory` JSON reader 0x1e8c2c0. The two bodies agree up to
  instruction 1739. They differ only in cleanup blocks that free the entries
  vector of `sots`:
  - #115 calls 0x1da6080, a 40-byte `drop_in_place` of the vector of 192-byte
    buckets that calls 0x23248a0 and frees the buffer, with no landing pad;
  - the rebuilt reader inlines the freeing of that buffer in three cleanup
    blocks. Its own `drop_in_place::<Vec<Bucket<SettledOutcome, SettledOutcomeSpec>>>`
    is 0x5e bytes and keeps a landing pad around the call to `Vec::drop`.

  The element drop (0x23248a0, five byte buffers per bucket) is the same in
  both. So the difference is where the vector drop is compiled and whether
  `Vec::drop` is known not to unwind there, not the field types.
  `near.py` also lists the codegen units of the rebuilt functions:
  - the reader is in unit 01, with its own local copy of the vector drop;
  - copies of that drop sit in units 00, 01, 02 and 15;
  - `Vec::drop` is in unit 13 alone, so each copy reaches it through an invoke
    with a landing pad.

  #115 also has one such copy per reader family: 0x1da6080 next to the JSON
  reader and 0x1893e40 next to the MessagePack one. Each calls 0x23248a0 with
  a plain call.
- `Slab` JSON reader 0x1f4b070. It has the same kind of difference: the rebuilt
  reader inlines an extra capacity test and free (`test r12, r12; je;
  imul rsi, r12, 0x110`) of the 0x110-byte entry vector in a cleanup block.
- `SettledOutcomeHistory` MessagePack `any_inner` 0x18d5760. The first
  difference is the frame size, 0x7b8 against 0x7c8. In the array path the
  same blocks are laid out in a different order.
- `Level` JSON reader 0x1eb84c0. Field placeholders and result layout agree
  (an 0x80-byte result):
  - three `Option<Option<BookOrderKey>>` slots start at 2;
  - `p` starts at 0x8000000000000001 and `q` at 0x8000000000000000;
  - `s` starts with tag 0.

  The frame is 16 bytes larger (0x2f8 against 0x2e8). The extra code is a byte
  flag for "`p` not seen". The rebuilt reader sets `[rsp + 0x108]` to 1, clears
  it when `p` is read, and tests it for the duplicate check and the default.
  #115 compares the slot itself with 0x8000000000000001 (`cmp rcx, r13`). The
  flag comes from where the drop of `p` is compiled, not from the type of `p`:
  - #115 calls 0x1d989c0 four times. This 0xab-byte function tests the store
    tag, then either frees a ring of 24-byte rows or walks the tree through
    0x2447830, so it reads as the drop of `L1Map<PriorityKey, BookOrderKey>`
    with the tree drop inlined into it;
  - the rebuilt reader inlines that drop, whose tag test is the flag, and calls
    `BTreeMap::drop` four times instead.

  No source variant of `p` was built for this reason.

Codegen units. A diagnostic run of RE-012-node115-tcp-write-polls `cgusim.py`
on the state library at default units ([`cgusim.log`](lane-a/cgusim.log))
predicts the partition only in part:
- 34 of 61 initial unit sizes equal rustc's own estimates;
- 51,467 of 73,502 items land in the predicted unit, and 73,410 when unit
  numbering is ignored.

[`units.py`](lane-a/units.py) replays the merge at other counts
([`units.log`](lane-a/units.log)). The JSON readers start in initial unit 1,
`Vec::drop` in 13 and `BTreeMap::drop` in 12. Only 2 units puts all three in
one unit. With the library at 2 units ([`near-u2.log`](lane-a/near-u2.log))
the JSON readers of `SettledOutcomeHistory`, `Level` and `Slab` no longer
exist as functions, because they are inlined into their callers. The
MessagePack reader becomes 11,654 B (ratio 0.7324).

- L1Map MessagePack map readers, shape 980: 0x5990340 and 0x5980c10, 1,321 B
  each. [`levelkey.sh`](lane-a/levelkey.sh) builds the state harness with an
  edit of `book.rs` and runs [`first-diff.py`](lane-a/first-diff.py). #115 reads
  each key with an inline marker read and a call to 0x33ed210. That function is
  `rmp_serde::decode::any_num` for the `NonZero<i64>` visitor (window label in
  `dep-vendored-crates-06`). The rows are built by 0x4db5310, and the 136-byte
  rows sort with a signed compare (RE-001-node115-l1map-signed-rows).
  - The harness keys the level map of a book half by `Px` (a `NonZeroU64`
    newtype read through `deserialize_newtype_struct`). Its
    `Rows<Px, Level<PerpMarket>>::visit_map` is 1,129 B, ratio 0.4895
    ([`levelkey-px.log`](lane-a/levelkey-px.log)).
  - With [`levelkey.edit`](lane-a/levelkey.edit), `Half::levels` becomes
    `L1Map<NonZeroI64, Level<M>>`. The reader is then 1,271 B, ratio 0.9261, 7
    differing runs ([`levelkey-nz.log`](lane-a/levelkey-nz.log)), and it calls
    the same `any_num::<NonZero<i64> visitor>`. The remaining difference is
    cleanup: #115 inlines the drop of the row vector as a loop over the row drop
    0x5b10a50, and the rebuild calls `Vec::drop` out of line.
  - The same edit with the library at 6 units, where `units.py` puts the row
    reader and `Vec::drop` in one unit, is worse: 1,457 B, ratio 0.8576
    ([`levelkey-nz6.log`](lane-a/levelkey-nz6.log)).

  - [`rows.edit`](lane-a/rows.edit) adds to that key `#[inline(never)]` on
    `L1Map::from_unique_rows`, and the duplicate test of
    RE-001-node115-alt-l1map-bulk. #115 calls the constructor out of line from
    both reader shapes. The result is the same: 1,272 B, ratio 0.9261
    ([`levelkey-rows.log`](lane-a/levelkey-rows.log)).

  So the keys of a book half's level map are signed nonzero 64-bit integers
  in #115, not the unsigned `Px`; the harness is not changed. The sign is
  settled in [RE-006-node115-level-key-sign](../RE-006-node115-level-key-sign/):
  the book insert (0x5911890 and three other copies) negates the price for
  side byte 0 and keeps it for side byte 1, and the best price of each half is
  the magnitude of its smallest key, so side 0 is inferred to hold the bids.
- L1Map MessagePack map readers, shape 889: 0x5984e20 and 0x5982040, 1,427 B
  each. Each reads its key through `deserialize_newtype_struct` (0x479cce0),
  builds rows with an out-of-line `from_unique_rows` (0x4dafed0, 0x4dbada0)
  and drops a tree in its rows. The closest rebuilt reader is
  `Rows<User, BTreeSet<Token>>::visit_map` at 1,230 B, ratio 0.3815 in all
  four builds. The value readers 0x4c04870 and 0x4a879e0 call the `BTreeSet`
  sequence visitor, so the value is a set. Its element type is not identified,
  and the #115 frame is 0x30 bytes larger (0x158 against 0x128).
- `TrailingStopOrder` writer 0x2d38310 (1,231 B, shape with 6 copies:
  0x2d38310, 0x2d38fb0, 0x38cc0a0, 0x38cc570, 0x5a1f670, 0x5a20360). The writer
  harness of RE-004-node115-order-record-writers rebuilds it at 1,231 B, with
  two differing instructions ([`tsw-v0.log`](lane-a/tsw-v0.log), from
  `writers.py --near`). In both, before the keys `a` and `b` of the two skipped
  options, #115 tests the struct-map flag with `cmp byte ptr [r14 + 0x1b], 0; je`
  and the build tests it with `cmp ..., 1; jne`. The same flip shows in
  `Relationships` 0x260dfe0 for its skipped options `p` and `s`. The key of the
  non-skipped field `c` uses `cmp 1; jne` in both. Negative control
  ([`tsw.sh`](lane-a/tsw.sh) with [`v1.edit`](lane-a/v1.edit), tail of the log
  in [`tsw-v1-tail.log`](lane-a/tsw-v1-tail.log)): skipping with
  `Option::is_none` instead of `is_default` makes `Relationships` worse. #115
  keeps the skip decision in a byte (`test bpl, bpl`, `cmp byte ptr [rsp + 0x20], 0`),
  which the `is_default` build reproduces and the `is_none` build does not. The
  callees are the rmp 0.8.14 functions in both builds. The cause of the flip is
  not known.
  Four more variants ([`variants.sh`](lane-a/variants.sh), log
  [`tsw-v2-v5.log`](lane-a/tsw-v2-v5.log)) do not remove it:
  - `codegen-units = 1` inlines differently and rebuilds the writer at 1,081 B;
  - `lto = "fat"` and dropping the `to_vec` instances print nothing, because
    `writers.py --near` no longer finds all of its rebuilt functions;
  - a hand-written `Serialize` for `TrailingStopOrder`
    ([`v5.edit`](lane-a/v5.edit)), which skips with `if let Some`, gives the
    same 1,231 B and the same two flipped tests.

  So the flip does not come from the derive.

## Replay

```sh
p=research/work-items/RE-008-fam-a-order-decoders
s=$("$p/build.sh" state); t=$("$p/build.sh" second); e=$("$p/build.sh" exchange); w=$("$p/build.sh" wires)
python3 "$p/census.py" --verify --rebuild "$s" "$t" "$e" "$w"
python3 "$p/state-fields/fields.py" | diff - "$p/state-fields/fields.tsv"
(cd "$p/state" && cargo +1.95.0 check --offline --target x86_64-unknown-linux-gnu --features sizes)
python3 -m unittest tests/test_fam_a_order_decoders_115.py -v
python3 "$p/state-fields/runtime.py" | diff - "$p/state-fields/runtime.txt"
# lane-A near misses (deps folder of `build.sh state`; RE-004-node115-order-record-writers and RE-001-node115-alt-indexmap-dupkey-visitors must be checked out for tsw.sh)
python3 "$p/lane-a/near.py" "$s"
# near-u2.log: the same with CARGO_ARGS="--config profile.release.package.fam_a_decode.codegen-units=2" for build.sh state
# codegen units (diagnostic -Z flags, RUSTC_BOOTSTRAP; RE-012-node115-tcp-write-polls checked out); the host linker
# must be a real one because the library has build scripts
python3 -B research/work-items/RE-012-node115-tcp-write-polls/cgusim.py --manifest "$p/state/Cargo.toml" \
    --package fam_a_decode --units 16 --default-units --cargo-arg=--config \
    --cargo-arg='target.x86_64-unknown-linux-gnu.linker="cc"' --show SettledOutcomeHistory \
    --show 'Vec<.*Bucket<.*SettledOutcome, .*SettledOutcomeSpec>' --show 'L1Map<.*PriorityKey, .*BookOrderKey>' \
    --show 'BTreeMap<.*PriorityKey, .*BookOrderKey>' --show 'book::Level<' --dump work/cgu-base.json
python3 -B "$p/lane-a/units.py" work/cgu-base.json 16 2 3 4 5 6 7 8 10 12 16 24 32
"$p/lane-a/levelkey.sh" px none
"$p/lane-a/levelkey.sh" nz "$p/lane-a/levelkey.edit"
"$p/lane-a/levelkey.sh" nz6 "$p/lane-a/levelkey.edit" 6
"$p/lane-a/levelkey.sh" rows "$p/lane-a/rows.edit"
"$p/lane-a/tsw.sh" v0 pass
"$p/lane-a/tsw.sh" v1 "$(cat "$p/lane-a/v1.edit")"
"$p/lane-a/variants.sh"
```

Builds are offline and use crates vendored in this repository. On a host without
a Linux linker the last link step fails after the compared objects exist.
Results: [offline.log](offline.log).
