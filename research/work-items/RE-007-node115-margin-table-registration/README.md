# RE-007: node #115 margin-table registration: stored tiers start at 0 with nonzero leverage

- Component ID: `risk` (task RE-007, acceptance issue #3916)
- Target release and full SHA-256: Linux x86-64 `hl-node` #115, 105,896,032 bytes,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Source commit / reference commit: repository base `5e66f50ac629f4f4179f2c428f1bcdab955385dc`; no upstream source used
- Claim status: observations are instruction bytes, decodes, relocations,
  `.rodata` words and whole-`.text` reference scans, all re-derived by
  `verify.py`. The chain conclusion below is an inference from them. Names
  such as `RawMarginTable`, `description`, "upper bound" and "deduction" are
  inferences. `maxLeverage` and every quoted message are observed strings.
  Unresolved items are listed at the end.
- Scope included: the `RawMarginTable` validator FDE `[0x469be20,0x469c4f4)`;
  its tier-map insert `0x3cdd240` and search `0x45577c0`; all seven
  registration call sites; the custom-table insert `[0x3c42880,0x3c43141)`;
  the seed `0x3c41b70` with its clone `0x38b4cb0`; and the `maxLeverage`
  decoding into `RawMarginTier`. The resolver `0x3c43150` and the built-in
  initializer `0x38dfb50` are re-anchored only. Their semantics come from
  [`RE-007-node115-margin-resolver`](../RE-007-node115-margin-resolver/).
- Scope excluded: snapshot or state loading of the custom map, the users of
  the shared search `0x4556c50` other than the insert and the resolver, how an
  asset's table ID is chosen (see
  [`RE-007-node115-asset-registration-path`](../RE-007-node115-asset-registration-path/)
  rule 5), and the soft-overflow diagnostic `0x4524e40`.

[`RE-007-node115-update-leverage-margin-gate`](../RE-007-node115-update-leverage-margin-gate/)
left two premises open: every table it reads has a tier at key 0, and every
tier's leverage byte is at least 1. This packet closes both for every table
that registration or the seed can store. It also shows that the gate's
resolver returns that stored tier map unchanged.

## Reproduce

Linux, Python 3.12.3, Capstone 5.0.7, NumPy 2.3.5, from the repository root
with the target materialized. Static only: no target code is executed or
emulated.

```sh
D=research/work-items/RE-007-node115-margin-table-registration
python3 "$D/collect.py"   # rewrites records.json; prints {"problems": []}
python3 "$D/verify.py"    # digest, re-derivation, Rust bindings, 40 controls
sha256sum -c "$D/MANIFEST.sha256"   # paths are repository-relative
CARGO_TARGET_DIR=work/target/risk-exchange cargo test --offline --locked \
  --manifest-path src/clearinghouse/Cargo.toml
```

`verify.py` re-derives every `records.json` field except `tools`. It also
checks pinned Capstone text at the predicate VAs and binds the Rust
constants, messages and error tags to the target. Each in-memory corruption
control must be rejected. A full run took 106 s with a 0.7 GB peak.

## Evidence

Claim IDs match `anchors.py`. All VAs are link-time addresses.

### N: `maxLeverage` is a nonzero byte

- N1. The serde_json `RawMarginTier` body `0x1f31100` decodes `maxLeverage`
  through `0x1e23ec0` in its map arm (`0x1f3153c`) and its sequence arm
  (`0x1f315be`). Byte 0 means "unset" for the duplicate test (`0x1f314cd`)
  and the missing test (`0x1f315e3`, then `missing_field("maxLeverage")` at
  `0x1f315f1`). Ok stores the byte at +8 (`0x1f312c8`). Err stores 0 there
  (`0x1f31731`). The `Vec` consumer reads byte +8 and takes 0 as Err
  (`0x2684dc7`, `0x2684dcc`, `0x2684dce`). The tier is 16 bytes: lower bound
  at +0, leverage byte at +8.
- N2. `0x1e23ec0` accepts unsigned and signed integers exactly in 1..=255.
  Both arms compute `v - 0x100 > -0x100` unsigned (`0x1e23fc0..0x1e23fce`
  and `0x1e23fdc..0x1e23fea`). Ok writes the byte (`0x1e23fec`). Any other
  integer becomes `invalid_value(Unsigned)` with vtable `0x6435170`
  (`0x1e2402a`, `0x1e24040`). Floats become `invalid_type` against the same
  vtable (`0x1e23fff`).
- N3. Eight vtables have the shape {drop 0, size 0, align 1, fmt}. Their fmt
  slots resolve to `0x26a1490`, `0x38db980` or `0x5942090`. Each of those
  writes "a nonzero u8" (`0x945194`, 12 bytes). Census: the string has
  exactly these three code users, and their RELATIVE slots are exactly the
  eight fmt slots.
- N4. The eight static "struct RawMarginTier with 2 elements" slots have 23
  code users in 13 FDEs. Ten of those FDEs reach one of the 21 FDEs that use
  the nonzero-u8 vtables within three direct calls (paths in `records.json`).
  The other three, `0x184fe50`, `0x2fd6ab0` and `0x48276c0`, are
  byte-sequence bodies that cannot produce a tier:
  - Each stores the Ok tag 9 at exactly one place (`0x184ff36`, `0x2fd6b96`,
    `0x48277a6`).
  - Every path to that store takes the `je` after `cmp al, 9` (`0x184feb0`,
    `0x2fd6b10`, `0x4827720`). That compare tests the byte that element 0's
    helper wrote to `rsp+8`.
  - The six element helpers have no jump. Each makes one call, to one of
    three constructors, passing on the caller's output pointer.
  - Every returning path of those constructors passes the store of tag 6
    (`0x18be19d`, `0x30467bd`, `0x489230d`).

  `collect.py` checks these paths. Body 1's helpers build
  `invalid_type(Unsigned(byte))` expecting "tuple struct Unvalidated"
  (`0x25d5870`, `0x25d5220`, fmt `0x25eb470`).

Inference: N1 shows that rustc uses byte +8 == 0 as the Err niche of
`Result<RawMarginTier, _>`. That niche is legal only if 0 is an invalid value
of the field's type. Every `RawMarginTier`, from any decoder, therefore has a
leverage byte in 1..=255. N2–N4 show the decoders that produce it.

### V: the validator `0x469be20`

Arguments: `rdi` is the output, `rsi` the `RawMarginTable`, `rdx` a metadata
word. The input has the description String at +0 (cap, ptr, len) and the
tiers Vec at +0x18 (cap +0x18, ptr +0x20, len +0x28). Checks run in this
order:

| # | Test | Result |
| --- | --- | --- |
| V1 | description length >= 251 (`0x469be47`) | `0x16c`, length at +0x18 |
| V2 | tier count >= 4 (`0x469beaa`) | `0x158`, count at +0x18 |
| V3 | tier count == 0 (`0x469bee4`) | `0x16b` "empty tiers" |
| V4 | first bound >= `0x0ccccccccccccccc` (`0x469bee9..0x469bef9`) | `0x154`, value at +8 |
| V5 | first bound != 0 (`0x469befb`) | `0x16b` "lower bound should start at 0" |
| V6 | first leverage >= 51 (`0x469bf50`) | `0x42`, byte at +2 |
| V9 | second bound: >= limit (`0x469c04a`), then > 1e15 (`0x469c05b`) | `0x154`, or `0x16b` "ntl bound too large" |
| V10 | per later tier: bound >= limit, leverage >= 51, leverage >= previous (`0x469c1aa`, `0x469c1bf`, `0x469c1c9`) | `0x154`, `0x42`, `0x16b` "max leverage should decrease for each tier" |
| V12 | the next tier's bound, if any: >= limit, then > 1e15 (`0x469c262`, `0x469c27a`) | `0x154`, `0x16b` "ntl bound too large" |
| V13 | previous bound >= current bound (`0x469c28b`) | `0x16b` "lower bound should increase for each tier" |

V7/V14: rows go into a map that starts as the empty deque {0, 8, 0, 0}
(`0x469bf71`, `0x469c0ff`). Each tier becomes key = its bound, value =
{upper-bound tag, upper-bound value, deduction, leverage byte}. Every row but
the last is inserted with tag 1 and the next bound (`0x469c2a5..0x469c2f1`).
The last row has tag 0 (`0x469bf9c` single tier, `0x469c37c` loop exit). Its
value word is whatever `r10` holds at `0x469bfa9`. V11: deduction c0 = 0 and
`c_i = c_{i-1} + lb_i / (2*max_i) - lb_i / (2*max_{i-1})` (`0x469c1dc..0x469c238`).
A carry or borrow calls the diagnostic at slot `0x64e4ea8` with
`l1/src/qtys/impl_ntl.rs:26:1` and saturates (`0x469c3a1`, `0x469c249`). V8:
Ok writes the description at +8..+0x20, the map at +0x20..+0x40, the
metadata at +0x40 and tag `0x1a2` (`0x469bff8..0x469c015`). The messages
come from the Display table `0x7d8c1c` (dispatcher `0x46ef710`). Tag `0x16b`
uses the template at `0x432d52` ("Invalid new margin table: {}"). Its argument
formatter `0x46dd7f0` tail-calls `0x167fa70` through slot `0x64df720`. That
function first tests the formatter's width and precision flags
(`0x167fa88`), which is inferred to be `Formatter::pad`. The reason is
therefore written without quotes.

L1/L2: the tier-map insert `0x3cdd240` binary-searches 40-byte entries
(`0x455782c`, `0x4557830`) and inserts at the search position
(`0x3cdd4ce`). A tree shorter than 32 entries is flattened first
(`0x3cdd279`). A flat map of 64 or more entries becomes a tree on a missing
key (`0x3cdd3e8`). The validator inserts at most three keys, strictly
increasing, so its output stays flat with keys in order.

### B: the stored table is the validator's output

- B1. GOT slot `0x64e6b18` is the only RELATIVE slot whose addend is the
  validator. There are no direct references. Its seven code users are the
  registration sites. Each tests `cmp eax, 0x1a2` and branches away on error.
  The Ok path then reaches the insert call through slot `0x64e6b20`, the only
  slot for `0x3c42880`, which also has seven users and no direct references.
  `collect.py` tracks every stack byte from the validator's output +8..+0x48
  to the insert's `rdx` buffer. It finds a byte-exact copy at all seven
  sites, with no write to non-stack memory and no frame address passed to an
  intermediate call. Store and metadata come in two shapes:

  | Shape | Sites (validator call) | Metadata argument | Insert store |
  | --- | --- | --- | --- |
  | A | `0x28cf6c4`, `0x538ece8`, `0x5399b08` | 0 | `rax` returned by `0x446b3f0` at `0x28cf72b`, `0x538ed4f`, `0x5399b6f` |
  | B | `0x2c49d8e`, `0x55af14e`, `0x55b4e4e` | `[r13 + 0x58]` | `r13`, unwritten in between |
  | B | `0x38b4796` | `[rbp + 0x58]` | `rbp`, unwritten in between |

- B2. The insert `0x3c42880` checks first and returns on failure:

  1. More than 99 entries (`[store+0x48]`, `0x3c428a9`): `0x17b`.
  2. An empty map: `0x16d`.
  3. New ID = largest key + 1: the last 72-byte flat entry (`0x3c42a7b`) or
     the rightmost tree key (`0x3c42a27`), then `inc` (`0x3c42a8a`).
  4. A new ID <= 50 (`0x3c42a91`): `0x16d`.

  Otherwise it applies the same 32/64 representation rule as L1 (`0x3c42aa9`,
  `0x3c42c57`). It writes the entry {new ID, table bytes 0..64}
  (`0x3c42d09..0x3c42d30`) and inserts it (`0x3c42d4b` or `0x3c42f37`). It
  returns `0x1a2` without the ID. Census: the flat entry insert `0x4549c40`
  has one caller (`0x3c42d4b`). The tree insert `0x3709ea0` has two (the seed
  and `0x3c42f37`). The flat-to-tree conversion `0x387e910` has one.
- B3 (re-anchored). The resolver sends IDs >= 50 (`0x3c4315d`) to the same
  custom map. It returns value+0x18 as the tier map (`0x3c43272`), and value
  is entry+8 in the flat case (`0x3c43265`). Payload offset 0x18 is the
  validator's map (V8).
- B4. The seed `0x3c41b70` has one caller, `0x447f01b`, through slot
  `0x64e9658`. It builds the borrowed view {name pointer 1, length 0,
  `&builtin[50]` (`0x64fbf30`), metadata} and copies it with `0x38b4cb0`.
  That copy is reachable only through slot `0x64e94f0`, which has one user.
  It stores the result under key 50 (`0x3c41bea`, `0x3c41d08`) and keeps it
  flat for up to 64 entries.
- B5 (re-anchored). Built-in slot i in 1..=255 is one row {key 0, None, 0, i}.
  Slot 0 keeps the empty deque {0, 8, 0, 0} at `0x458820`.

Inference, limited to the writers enumerated here: every table the resolver
can return for an ID >= 50 is the validator's Ok output or the seed. Both have a first key of 0, one to three
rows, and leverage bytes in 1..=50 that strictly decrease. Built-in IDs
1..=49 have one row at key 0 with leverage = ID. Built-in ID 0 is the only
empty table.

## Implementation and comparison

New module `src/clearinghouse/src/margin_table_registration.rs`, registered in
`lib.rs`. It is an independent implementation of the established semantics.
It provides `validate_margin_table`, `insert_custom_table`,
`seed_custom_tables`, `register_margin_table`, `decode_max_leverage`,
`next_deduction` and `RegistrationError`, whose tags and Display text match
the target. It produces the existing `StoredTable`, `TierStorage` and
`CustomTables` types, so `margin_resolver::resolve` and
`TierTable::first_tier` consume its output directly. The only change to
`margin_resolver.rs` makes `BUILTINS` `pub(crate)` for the seed.

`verify.py` parses the module and binds `MAX_DESCRIPTION_LEN`, `MAX_TIERS`,
`NTL_INPUT_LIMIT`, `MAX_LOWER_BOUND`, `MAX_TIER_LEVERAGE`,
`MAX_CUSTOM_TABLES`, `SEED_TABLE_ID`, `TREE_TO_FLAT_LEN` and
`FLAT_TO_TREE_LEN` to 18 target immediates. It binds the five reason
strings to the validator's (lea, length) pairs and the error tags to the
Display table.

The 14 unit tests cover:

- every boundary in the table above;
- the check order inside the loop;
- worked deductions, including per-term flooring;
- saturation;
- an exhaustive run over 120,099 tier lists from boundary values. Exactly
  the 65 lists that meet the rules are accepted, and each accepted table
  satisfies `first_tier` with leverage in 1..=50;
- IDs 51..=149, the 100-table cap, the flat-to-tree switch at ID 114,
  flattening below 32, empty and wrapping IDs;
- that `resolve` returns the registered rows.

No compiled function is compared with the target and no byte-window match
is claimed.

## Results and limitations

`records.json` holds:

- 39 complete FDEs (240,332 bytes, 46,904 instructions) and 346 anchors;
- 27 slots, 19 strings, 1 data constant, 7 Display tags and 8 vtables;
- 7 copy chains;
- 6 element-helper, 3 constructor and 3 byte-body path checks;
- 20 code-reference and 6 relocation census entries;
- the decoder-reachability paths.

`verify.py` checks 115 predicates, 18 immediate bindings, 5 message bindings
and the tag set. It rejects 40 of 40 corruption controls. The crate passes
32 unit tests, 16 integration tests and 0 doctests. No acceptance gate
changes.

Remaining unknowns:

- Other writers of the custom map. State or snapshot loading may build it
  without the validator. Mutation through the ten users of the shared search
  `0x4556c50` is not excluded. Those users are pinned in `records.json` but
  not classified, and the search may also serve other maps with 72-byte
  entries.
- Built-in ID 0 is empty. Rule 5 of the asset-registration path checks only
  IDs >= 50. Whether any path stores ID 0 for an asset is open.
- The nine other decoding `RawMarginTier` bodies are tied to the
  nonzero-u8 decoders by reachability only. Their nonzero result rests on the
  type-level niche in N1.
- The selector `0x446b3f0` is not decoded. That it cannot write the caller's
  frame copy rests on no frame address being passed to it within the window.
- The census counts rel32 references (direct branches and RIP-relative
  operands followed by 0, 1, 2 or 4 immediate bytes) inside FDE-covered code,
  plus RELATIVE relocations. References computed at run time are not counted.
- The diagnostic `0x4524e40` and the stale value word of a `None` upper bound
  are not modelled. The model writes 0 for that word.

Next question: does the state loader that rebuilds the custom map at
`store+0x30` re-run `0x469be20`, or otherwise exclude unvalidated tables, and
can an asset end up with margin table ID 0? Start from the deserializer that
produces the 64-byte table values, and from the writers of an asset's table
ID beyond rule 5.
