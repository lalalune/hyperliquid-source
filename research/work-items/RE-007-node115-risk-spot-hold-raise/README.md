# RE-007: node #115 spot hold raise `0x3bf4b00` (partial rebuild, tail unmatched)

- Component ID: `risk` (task RE-007, acceptance issue #3916)
- Target: Linux x86-64 `hl-node` #115, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Window: complete `.eh_frame` FDE `0x3bf4b00..0x3bf4c25` (293 B, FDE at
  `0xe4f744`, no LSDA), from `make fde-index`
- Claim status: observation (bytes, offsets, call targets, panic Location);
  inference (names, types, source shape). Partial: no window is registered
  and no gate changes.
- Source used: indexmap 2.10.0 and hashbrown 0.15.4 from crates.io (MIT OR
  Apache-2.0), otherwise independently written. `#![forbid(unsafe_code)]`.

## Question

The spot balance guard packet (`../RE-007-node115-risk-spot-balance-guards`)
named this function as its next step: it raises a per-token `hold` by `wei`
under the same `hold + wei <= total` rule, but reaches the user state through
an `IndexMap` entry. Does it rebuild from independent Rust?

## Observations (binary)

Arguments `(self, user, token, wei)`, returns `bool` in `al`.

1. `token >= [self + 0x38]` writes the 16-bit value `0x00fa` at `rsp+0x20`,
   calls `0x3d08df0` with that address and returns false. This is an error
   value of a `u16`-tagged enum with drop glue being dropped.
2. `wei == 0` returns true before any map access.
3. Calls `0x4717440(k0 = [self+0x3a8], k1 = [self+0x3b0], user)`, copies the
   20-byte user to the stack, then calls `0x3ee69c0(self+0x388, hash, &eq)`
   where `eq = (&user_copy, [self+0x378], [self+0x380])`. A null result
   returns false. The index is read from `[bucket-8]`, bounds-checked against
   `[self+0x380]` (panic via GOT `0x64df620`, `Location` `0x6476660`) and
   scaled by `0x70`.
4. `Location` `0x6476660` is
   `/home/ubuntu/hl/code_Mainnet/z_vendor/indexmap/src/map/core/entry.rs`
   line 195 column 26 (path via RELATIVE relocation to `0x44b746`). In
   indexmap 2.10.0 that line is `OccupiedEntry::get_mut`.
5. Calls `0x3ccabb0(out = rsp+0x20, value, token)` then
   `0x3f16820(rsp+0x20)`, which returns a pointer `p` with `total = [p]`,
   `hold = [p+8]`.
6. Tail: `sum = wei + hold`, `fits = sum <= total` (computed first),
   overflow tested as `sum < hold`; when `fits` and no overflow it stores
   `[p+8] = sum` and returns true, else false.

## Inferences

- `self + 0x370` is an `IndexMap<[u8; 20], SpotUserState, RandomState>`:
  entries `Vec` (`cap 0x370, ptr 0x378, len 0x380`), indices `RawTable`
  at `0x388`, hasher keys at `0x3a8`; bucket stride `0x70` with the value
  first. This is the same map that `0x4716cc0` reads in the sibling packet.
- The user key is passed by value and looked up with
  `user_states.entry(user)` then `OccupiedEntry::get_mut` (step 4 and the
  stack copy that only the equality closure uses). `0x4717440` is the
  `IndexMap::hash` helper with its `&RandomState` argument promoted to two
  registers; `0x3ee69c0` is `RawTable::find`.
- `0x3ccabb0`/`0x3f16820` are the per-user token balance map `entry` and
  `or_default` (out of line, 112-byte entry value at `rsp+0x20`).
- `self + 0x28` is a token `Vec`; the guard is `tokens.get(token)` returning
  `Err(variant 0xfa)` that the caller discards.

## Rebuild and comparison

`candidate/` is the best candidate. `replay.sh` builds it with rustc 1.95.0
(`opt-level=3`, `codegen-units=1`, `overflow-checks`) and compares the unlinked
symbol with `compare.py`. Two builds in different target directories
(`work/shr-a`, `work/shr-b`) give byte-identical compare output; both runs
are archived verbatim in `offline.log`, and `results.txt` equals each of them.

```
CARGO_HOME=/usr/local/cargo bash research/work-items/RE-007-node115-risk-spot-hold-raise/replay.sh work/a
```

| Measure | Result |
|---|---|
| Built / target bytes | 280 / 293 |
| Raw-equal positions | 192 |
| Relocation fields | 7; the four call fields sit at the same offsets as the target calls and resolve to `0x4717440`, `0x3ee69c0`, `0x3ccabb0`, `0x3f16820` |
| `[0x00, 0xc6)` (entry through `or_default` call) | equal except relocation fields and four branch displacement bytes (`0x16`, `0x21`, `0x9a`, `0xa3`) that point into the tail |
| `[0xc6, end)` | unmatched |

What shaped the matched part: `get_mut(&user)` and `get` keep
`get_index_of` out of line (with the `[]`/`[x]` fast paths, absent in the
target); only `entry(user)` + `get_mut` reproduces the inline hash/find with
the stack key copy. A `Result<(), E>` token check makes LLVM store the tag
before the branch (`adc r8w, 0xfa`); `ok_or` builds the error eagerly; only a
lazy `match` on `tokens.get` gives the target store-and-drop path. The entry
value must be 112 bytes for the `0x90` frame. Without other callers of the
same map monomorphs, hash and find inline.

## Negative results for the tail (all rebuilt, none matched)

Each changes only the hold-raise code after `or_default`.

| Source shape | Size | Shape |
|---|---:|---|
| `match checked_add { Some(h) if h <= total => store }`, `let-else`, `match`-to-bool, `Result<(), E>` helpers, `&self` `can_hold` helper (inline or not) | 272 | `add; jb; cmp total; ja; store` |
| `checked_add(..).filter(..)` with `if let` or `.map(store).is_some()` | 293 | right block layout, but an `Option<u64>` tag phi (`cmp rdx,1`) and the total compare after the overflow branch |
| `&mut self` method `try_hold` with `checked_add(..).map(..).unwrap_or(false)` (candidate), `map_or`, `is_some_and`, `matches!` | 280 | target `mov rdx,[p+8]; add; cmp sum,hold` sequence, total compare after overflow branch, no byte phi |
| `overflowing_add` with `&` / `&&` combinations | 275-281 | as above |
| same with the method in another module, ThinLTO, 16 CGUs (linked) | 272-280 | unchanged |

The candidate optimized IR ends in
`select i1 %no_overflow, i1 %fits, i1 false, !prof {2000, 2002}` feeding the
store branch, which SelectionDAG splits into two branches. The target instead
shows the CodeGenPrepare/SelectOptimize select-to-branch form: `fits`
computed in the entry block and a byte phi `(fits, false)` tail-duplicated
into the overflow block. That suggests a select formed from the overflow
branch alone (strongly biased weights) and not merged with the store branch.
The source producing it is unknown.

## Limitations and next step

- No callee is reconstructed; `balance_entry` and `or_default` are
  placeholders that only fix the call shape. `SpotError` variants other than
  the `0xfa` tag are invented to give it drop glue.
- The object is unlinked; no claim about symbol placement, unwind or data.
- No registered window, no denominator change, no gate.

Next: obtain the pre-codegen IR shape for the tail by testing whether a
biased select survives when `fits` is produced by a separately optimized
(non-inlined at MIR level) `&mut self` callee whose own `if fits` branch is
absent, or compare `0x3bf4b00` with other callers of `0x3f16820` that use the
same tail.

## Correction (review follow-up)

The commit that added this packet (165afcf47) said the prefix `[0, 0xc6)`
matches modulo 7 relocation fields. That count is wrong: only 4 relocation
fields lie in the prefix (`+0x49`, `+0x92`, `+0xba`, `+0xc2`). The other 3
(`+0xf1`, `+0x10b`, `+0x114`) lie in the unmatched tail; their computed
target dest values (`-0x35893e7`, `-0x3bbbf3c0`, `0x194c94fb`) are
meaningless because the built and target tails do not line up, so the target
bytes read at those offsets are not relocation fields. The two-build claim is
now backed by `offline.log`.
