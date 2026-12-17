# RE-007: node #115 user-leverage update: margin premises, rejections and commit

- Component ID: `risk` (task RE-007, acceptance issue #3916)
- Target release and full SHA-256: Linux x86-64 `hl-node` #115, 105,896,032 bytes,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Source commit / reference commit: repository base `c11e06ce6e7d960305f5fbcb99dfb28c61a6df70`; no upstream source used
- Claim status: observations are instruction bytes, decodes, relocations and
  `.rodata` bytes re-derived by `verify.py`. Names such as `update_leverage`,
  `Leverage::{Cross,Isolated}`, "tier" and "available margin" are inferences.
  Unresolved items are listed at the end.
- Scope included: one position-margin path, end to end. It starts at the
  `UpdateUserLeverageAction` wire value and runs through the direct handler
  and the exchange entry. It then covers the complete gate FDE
  `[0x447c7d0,0x447d1cc)`, its two margin re-checks through `0x3beb700`, the
  clone writer and the committing writer. It also covers the BTree range
  `next_back` helper `0x3913c60` that the gate uses for the tier maximum.
- Scope excluded: the cross-margin fold `0x3beb980`, the size hook
  `0x4206f70`, the leverage aggregate `0x44831a0`
  (already in `RE-007-node115-leverage-aggregate-source`) and the other
  callers of `0x447c7d0`.

This answers the first bounded step of #3916 for the leverage-update path. It
closes the caller-supplied unit, domain and denominator premises of the
position-margin computation. It then follows that computation to the actual
accept or reject decision and the state written on acceptance.

## Reproduce

Linux, Python 3.12.3, Capstone 5.0.7, from the repository root with the
target materialized. Static only: no target code is executed or emulated.

```sh
python3 research/work-items/RE-007-node115-update-leverage-margin-gate/collect.py   # regenerates records.json
python3 research/work-items/RE-007-node115-update-leverage-margin-gate/verify.py    # PASS + 21 rejected controls
sha256sum -c research/work-items/RE-007-node115-update-leverage-margin-gate/MANIFEST.sha256  # paths are repository-relative
```

`collect.py` takes FDE extents from the repository's `tools/fde_extents.py`.
It decodes every listed FDE linearly from its unwind start and requires
complete coverage. It records 214 instruction anchors (bytes and Intel text),
15 `R_X86_64_RELATIVE` slots, 14 strings, 7 error-Display cases and the
division-by-10000 magic. `verify.py` first authenticates the digest. It then
re-derives all of these records and requires them to equal `records.json`. It
checks 51 exact-decode predicates written independently of the records.
Finally it applies 21 in-memory corruptions to a private copy: immediates,
displacements, branch senses, a shift count, a jump-table entry, a relocation
addend, a string byte and the magic constant. All 21 are rejected.

## Evidence

All addresses are link-time ELF virtual addresses. Claim IDs match `anchors.py`.

**W1/W2: the leverage value cannot be 0 on the wire path.** The Content
visitor `[0x2106a60,0x21076d4)` loads the expectation text
`struct UpdateUserLeverageAction with 3 elements` through slot `0x642b8c8`. It
decodes one field with `0x1fef1d0` at `0x2107016` and `0x210707d`. Its
accumulator `[rsp+0x60]` starts at 0, and its duplicate check (`0x2106fb0`)
reads 0 as "unset". At completion, 0 means missing field `leverage`: the name
pointer is `0x458f18` and the length is 8 (`0x21073a0`). Otherwise the visitor
writes the value at output +4, the `u32` asset at +8 and `isCross` at +0xc.
`0x1fef1d0` is a NonZero-u32-from-Content decoder:

- In the U32 arm a zero value is rejected through `invalid_value` (slot
  `0x64e0910`) with expected vtable `0x6436110`. That vtable's +0x18 entry
  (slot `0x6436128`) is `0x26a1680`, which prints `a nonzero u32`.
- The U64 arm accepts only 1..2^32-1.

The leverage therefore reaches the handler as a type-level nonzero `u32`.

**H1/X1: the caller-supplied units.** The direct handler `0x25bfd90` reads
payload +0 (leverage), +4 (asset) and +8 (`isCross` byte). It resolves the
asset through slot `0x64e5b38` (`0x46aac00`) and rejects market kind 1 with
`0x174`. It then calls `0x2c2cf50` with r8d = `isCross` and r9d = the
leverage unchanged. `0x2c2cf50` splits `asset / 10000` with magic
`0x346dc5d63886594b >> 75`; `verify.py` proves this is exact for every
`u64`. It bounds the dex index by exchange +0x7d0 and selects 0x510-byte
clearinghouses. Its three gate calls (`0x2c2d118`, `0x2c2d1ec`, `0x2c2d4eb`)
pass the saved `isCross` and leverage unchanged.

**G0–G8: the gate `0x447c7d0`** (2,556 bytes, 533 instructions). Arguments:
result rdi (u16 error tag), clearinghouse rsi, user rdx (20 bytes), asset
rcx, `isCross` r8b, leverage r9d. Checks run in this order:

1. The dex part must equal clearinghouse +0x50, and `asset % 10000` must be
   below clearinghouse +0x10. Otherwise the code reaches `Option::unwrap`
   with Location `l1/src/perp_meta.rs:163:38` (`0x447d14b`).
2. `isCross` with isolated-only byte +0x1c of the 32-byte asset row
   (clearinghouse +8) gives error `0x47`.
3. Row +0x18 is the margin-table id. It is looked up through slot `0x64e6dc0`
   (`0x3c43150`). Let `M0` be the first tier's max-leverage byte, or 3 when
   the table has no rows. If leverage > `M0`, the result is error `0x46`.
4. The user is looked up (`0x4716be0`); a missing user uses the shared empty
   user at `0x64fda80`. The position for the asset is read (`0x42051d0`): kind
   dword +0 (0 cross, 1 isolated), leverage +4, size +0x10 and table id
   +0x38. **Size 0 skips every margin check.**
5. If `isCross` differs from the position kind, the result is error `0x48`.
6. Notional `N = |size| * oracle_row.px`, with 96-byte rows at clearinghouse
   +0x150, count +0x158, px at +0x20 and a 128-bit MUL. Query
   `(Unbounded, Included(N))`, encoded as words {2, -, 0, N}, or
   `(Unbounded, Unbounded)` when the product overflows or exceeds 2^63-2.
   The query goes to `0x3cd80d0`. The selected tier's max-leverage byte
   `Mt` sits at row -8 in the flat representation; `Mt` is 50 when no tier is
   found. If leverage > `Mt`, the result is error `0x53` carrying `Mt`.
7. Only if the table id changed or the leverage decreased: clone the user
   (`0x44e8ae0`). `0x4204f00` writes position +0x38 = table id and +4 =
   leverage on the clone; it does not change the kind or isolated margin.
   Then call `0x3beb700` with selector `isCross ^ 1`. That call also gets the
   oracle vector at clearinghouse +0x148 and the clearinghouse as the
   margin-table store.
   - Table changed: mode 2. A negative available margin gives error `0x52`,
     which carries a clone of the asset-name String from row +0
     (`0x141e750`).
   - Leverage decreased: mode 1. A negative result gives tag
     `0x4a - isCross`: `0x49` for cross, `0x4a` for isolated.

   The clone is dropped (`0x44e1e60`). **Zero available margin is
   accepted**, because the branch is `js`.
8. Commit: get or insert the user (`0x4717440`, `0x3ee6740`, `0x4717ed0`)
   and insert the address into the set at +0x128 if absent. Then call
   `0x4203000`. Finally, insert into or remove from the set at +0x110 when the
   user's nonzero-position count at +0x20 changes from 0 to nonzero or back.
   The result is `0x1a2` (Ok).

**C1: the commit `0x4203000`.** It finds or creates the position and sets
+0x38 = table id. The new kind is cross if `isCross` and isolated otherwise,
and +4 = leverage. Isolated→isolated and isolated→cross leave the margin word +8
unchanged; cross→isolated resets it to 0. It calls the size hook `0x4206f70`. If the leverage changed,
it calls the leverage aggregate `0x44831a0`.

**M1/D1/D2: the denominators the gate feeds.** In the isolated path of
`0x3beb700`, the oracle row is `asset % 10000` with px at +0x20. The position
body (slot `0x64e95d8`, `0x448b800`) must return an isolated output. A
negative requirement panics. The result is
`account value (out+8) − requirement (out+0x28)` with overflow saturation.

- **Mode 1** divides the magnitude by position +4 with 32- or 64-bit `DIV`
  and no zero test (`0x448b85a`, `0x448b884`). On this path that divisor is
  the requested leverage written by `0x4204f00`. By W1/W2 and G3 it lies in
  1..=`M0` ≤ 255.
- **Mode 2** looks up the table from position +0x38 and calls `0x38b54b0`.
  That leaf issues the same `(Unbounded, Included(N))` query, reads
  `b = byte[row-8]`, divides by `2*b` without a zero test and subtracts
  `c = qword[row-0x10]`. Mode 2 is reached only after G6 accepted the
  leverage against the tier selected for the same table and
  `N ≤ 2^63-2`. So `b = Mt ≥ leverage ≥ 1`, and the divisor is at least 2.
  Both lookups read the same tier value; see B1.

**B1: one tier value field in every representation.** A tier is a `u64`
lower-bound key with a 32-byte value. The value holds the max-leverage byte
at +0x18 and the deduction `c` at +0x10.

- The table's first word selects the representation (`0x447c8c9`). Flat
  tables are a ring of 40-byte rows: the key, then the value. The gate reads
  `value = row + 8` for the first live row (`0x447c96a`–`0x447c98d`) and for
  the last row of the selected spans (`0x447cb28`, `0x447cb2c`).
  `0x38b54b0` takes the end of the same last row (`0x38b5520`–`0x38b5536`).
  Its reads at end−8 and end−0x10 are value +0x18 and +0x10.
- BTree nodes keep the values at +0, the parent pointer at +0x160, the keys
  at +0x168, the parent edge index at +0x1c0, the length at +0x1c2 and the
  edges at +0x1c8.
- The gate's first tier descends through edge +0x1c8 and reads value[0]
  +0x18 (`0x447c900`, `0x447c991`).
- For the selected tier the gate calls `0x3913c60`. That helper ascends
  through +0x160/+0x1c0 while the edge index is 0. It then returns key
  `node+0x168+8*(e-1)` in rax and value `node+32*(e-1)` in rdx
  (`0x3913cde`–`0x3913dec`). The gate reads byte rdx+0x18.
- `0x38b54b0` runs the same ascent inline (`0x38b5546`–`0x38b558f`). It
  reads `b = byte[node+32*e-8]` and `c = qword[node+32*e-0x10]`, which are
  the same value[e-1] +0x18 and +0x10.

So for the same table and the same `(Unbounded, Included(N))` query, `Mt`
and `b` are the same byte, in both the flat and BTree representations. If no
tier exists, the gate uses 50, while `0x38b54b0` reaches
`Option::unwrap` (location slot `0x646e368`, `0x38b55e4`).

**E1: the error Display.** `0x46ef710` dispatches on the u16 tag through the
relative table `0x7d8c1c`. The cases map as follows:

| Tag | Message |
| --- | --- |
| `0x46` | "Invalid leverage value" |
| `0x47` | "Cross margin is not allowed for this asset." |
| `0x48` | "Cannot switch leverage type with open position." |
| `0x49` | "Cross position does not have sufficient margin available to decrease leverage…" |
| `0x4a` | "Isolated position does not have sufficient margin available to decrease leverage…" |
| `0x52` | template `0x7dc459`, "Cannot automatically accept new margin tiers on {String at +8}…" |
| `0x53` | template `0x449f3b`, "Max leverage at current position size is {value at +4}x…" |

## Implementation and comparison

Not yet implemented in Rust. This packet supplies the established decision
order, constants and premises for an independent implementation. No compiled
comparison, byte-window registration or normalization mask is claimed.

## Results and limitations

Machine-readable results are in `records.json`: 14 complete FDEs (26,880
bytes), 214 anchors, 51 predicates, 15 slots, 14 strings, 7 Display tags and
21 of 21 controls rejected. No acceptance gate changes.

Remaining unknowns:

- The other `UpdateUserLeverageAction` decoders (`0x203c760`, `0x3a61300`,
  `0x3a7d800`, `0x56f2c30`) and the other callers of `0x447c7d0` are not
  checked for the nonzero premise. That includes the u8-leverage loop at
  `0x28d38c2`.
- `0x3cd80d0` itself is not decoded here. Its result tags (0 none, 1 flat
  spans, 2 tree range) and bound handling come from the existing packets
  `RE-007-node115-margin-range` and `RE-007-node115-margin-tree-range`. Both
  callers here dispatch on those tags in the same way (`0x447caf2`,
  `0x447cafb`, `0x38b54e7`, `0x38b54ed`). Same-row
  selection also assumes the table and oracle are not mutated between the
  gate's lookup and the re-check. Nothing between them writes either: only
  the clone is written.
- A table with no rows: the gate allows leverage up to 3 (`M0`) or 50 (no
  tier). A mode-2 re-check of such a table would then reach the no-tier
  unwrap in `0x38b54b0`. Whether registration can produce such a table is
  not checked here.
- Cross mode (`0x3beb980`) is not covered.
- The overflow branch (`N > 2^63-2`) leads into `0x448b800`'s signed-overflow
  diagnostic, whose return contract is open.
- `M0` = 3 for a table without rows, and the economic units of px, size and
  margin, are observations without a semantic name.

Next question: does registration guarantee two things for every stored
table? The candidate checks are the `RawMarginTable` errors "empty tiers"
(`0x7db2ca`), "lower bound should start at 0" (`0x7db2ad`) and "max leverage
should decrease for each tier" (`0x7d23df`). The two guarantees are a tier
covering N = 0 and a max leverage of at least 1. Answering this would also
close the mode-2 premise for paths that do not pass through this gate. After
that, the next step is the isolated-margin update path (errors
`0x4b`–`0x51`) through the same `0x3beb700` gate.
