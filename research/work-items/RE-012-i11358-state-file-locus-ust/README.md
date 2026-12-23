# RE-012 #11358: #115's reader of Locus field 4 `ust`, and a codec that loads its rows from a state file

- Component ID: ABCI state (`src/node115-abci/src/state/state_ust.rs`) and
  node runtime (`src/hl-node/src/abci_state_file.rs`), issue #11358,
  remaining-work step "Read a #115 state file into that structure": the `ust`
  rows that multiSig's `0x12c` check reads
  ([`RE-010-i11358-locus-ust-writers`](../RE-010-i11358-locus-ust-writers/README.md)).
- Target: Linux x86-64 node #115, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Claim status: observation for the interpreted outcomes listed in
  [`records.tsv`](records.tsv); inference where marked.
- Scope: the value reader `0x30afe30` that the Locus record reader
  `0x332c430` calls for `ust`, run directly on 240 encodings of the field
  value. Excluded: the Locus record itself (framing is
  `RE-012-i11358-state-file-framing`), the `expected ...` text of errors, the
  rmp_serde depth budget, what the row fields mean, and byte identity of any
  function.

Static only: the target was not executed. No #115 state file was used (a real
one needs a paid dataset sync, which is not authorized).

## Observed in the target

1. The Locus name matcher `0x3bd3ad0` compares a 3-byte key with `ust`
   (`0x3bd3b43`) and gives field 4 (`mov cl, 4` at `0x3bd3c9b`). In
   `0x332c430`, entry 4 of the map-path jump table `0x73da1c` is the arm
   `0x332cb63`, which calls `0x30afe30` with `rdi = rsp+0xc70`, `rsi = r15`,
   `edx = 0` (`0x332cb71..0x332cb7e`); the sequence path calls it at
   `0x332e710`. An error result has `0x8000000000000000` in its first qword.
2. `0x30afe30` passes the value to the sequence visitor `0x4704120`
   (`0x30b0019`). The visitor builds an IndexMap: a `RandomState` from the
   thread-local keys, an entry vector `{cap, ptr, len}` with 0x60-byte entries
   (hash at +0, row at +8..+0x48, 20-byte key at +0x48) and a hash table
   `{ctrl, mask, growth_left, items}` at +0x18. Each element is read by
   `0x331d6e0` as a `[key, row]` pair: the key by `0x32e36c0` (the `User`
   reader of the address maps), the row by `0x33a2a10`. Entries are inserted
   by `0x3ed0850` (`0x47043d9`). When an older value is returned
   (`cmp byte [rsp+0x9e], 2` at `0x47043e0`, 2 being the absent niche) the
   visitor builds the 13-byte text `duplicate key` and fails at once.
3. Interpreting `0x30afe30` on 240 encodings (98 accepted):
   - Outer value: only an array of pairs, or a bin (empty: no rows; any byte
     is refused as a pair, `invalid type: integer`). A map is `invalid type:
     map`. Rows keep the file's order (40 rows given in descending key order
     come back in that order); the table counts as many items as there are
     entries.
   - Pair: as the address maps (`[]`, `[key]` are `invalid length 0/1`, a third
     element is rmp_serde tag 4 with 2; a map is `invalid type`).
   - A repeated address (also with other hex case) is `duplicate key` as soon
     as its row is read, before later pairs; a bad row in the repeat is
     reported first.
   - Row: a map, an array, or a bin; 10 fields in the order `ln`, `R`, `C`,
     `P`, `t`, `no`, `f`, `r`, `a`, `s`. Every field has a default (an empty
     map, empty array or empty bin is a default row). Unknown names and
     indices from 10 are skipped; a name twice is `duplicate field`; an
     11-element array is tag 4 with 10. A non-empty bin is `invalid type:
     integer` at `ln` (its first byte), unlike u64 fields of other structs.
   - `ln`, `R`, `no`, `r`: unsigned 64-bit (negative is `invalid value`,
     float and nil `invalid type`, str/array a marker error). `C`, `P`:
     signed 64-bit (`-1` and `i64::MIN` accepted, `u64::MAX` is `invalid
     value`).
   - `t`: a `Time` text as in the times packet; default
     `1970-01-01T00:00:00` (date word `0x00f6401a`).
   - `f`: a bool only (an integer or nil is `invalid type`, a str or bin a
     marker error).
   - `a`: a variant index below 5 (above: `invalid value`; signed: `invalid
     type`), a name, or a one-entry map from either to nil (an empty map is tag
     4 with 0). The 11 names at `0x6476060` map to the variants as
     `d` `default` `dexAbstraction` `e` -> 0, `disabled` `i` -> 1, `z` -> 2,
     `u` `unifiedAccount` -> 3, `p` `portfolioMargin` -> 4; other names are
     `unknown variant`.
   - `s`: nil is none (byte 2); otherwise as `a` with two variants `s`, `v`
     (`0x6483ca8`).
4. The row bytes agree with the in-memory layout that the root visitor of
   `RE-009-i11359-compact-locus-ust` (`src/hl-node/src/checkpoint_root/locus_ust.rs`)
   reads: qwords at +0..+0x28 for children 0, 1, 2, 3, 5, 7; the clock at
   +0x30; the enum byte at +0x3c, the option byte at +0x3d (2 = none), the
   flag at +0x3e. The field order of the reader is the child order there.

## Inferred

- The row is serde-derived with `#[serde(default)]` on every field (or on the
  struct); `ln` is a newtype around an integer (a bin byte reaches it through
  a deserializer whose `deserialize_newtype_struct` visits a plain integer,
  which a derived newtype visitor refuses). `a`'s names are serde
  renames/aliases of five unit variants.
- The writer census (RE-010) shows admission adding to the row's `R` and
  storing `t`, `userRateLimit` reading `R` and `r`, and transfers changing `C`.
  Which business quantity each is, is not established here.

## Not recovered

The `expected ...` text of the errors, the depth budget of nested values, the
hash keys a real node draws, and the meaning of every row field and of the
`a`/`s` variants.

## Implementation

- `node115_abci::state::state_ust`: `Ust { rows: Vec<(User, UstRow)> }` in file
  order with the immediate `duplicate key` refusal; `UstRow` through the shared
  `fields!` struct rules; `Ln`, `Signed`, `Flag`, `Abstraction` and `Side` value
  readers for the per-field rules above; `read_locus_ust(&StateFile)` for Locus
  field 4. No new dependency, no lockfile change.
- `src/node115-abci/tests/state_locus_ust.rs` reads every row of
  `records.tsv` with `Ust::decode`.
- `hl-node check-reachability <file>.rmp` now ends its summary with
  `locus_ust=N`, `absent`, or `refused:ust:<error>`. It still exits 4, because
  the other codecs are not reconstructed; nothing uses the rows yet (multiSig
  keeps its refusal until the inner action's row and nonce use is shown).

## Evidence

- Change types: non-ui
- Proof of change: [verify.py](verify.py) authenticates the target, the
  matcher bytes, the jump-table entry, the arm's arguments, eight call sites
  of the reader chain, four format texts and the duplicate test with its
  `duplicate key` text; reruns all 240 interpretations and requires
  [records.tsv](records.tsv) to equal them. Four controls are each caught: the
  arm's call moved by one byte, the duplicate branch `je` -> `jne`, an input
  with the row key `R` renamed to `Q`, and an edited records row. Removing the
  Rust duplicate check makes the Rust test fail on the repeated-address rows.
- Interpreter additions in [`emulate.py`](emulate.py): a direct call of
  `0x30afe30`; a bump allocator for the jemalloc slots, memcpy/memmove/memset
  and memcmp; the three fs-prefixed loads of the thread-local hash keys moved to
  a fake block with fixed keys; `psllq xmm, imm8`; `cvtss2sd xmm, xmm`.
- Test results: see [offline.log](offline.log).
- Runtime logs: [offline.log](offline.log). Only the reconstruction and its
  tests ran.
