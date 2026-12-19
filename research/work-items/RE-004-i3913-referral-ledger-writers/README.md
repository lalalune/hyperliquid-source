# RE-004: Who writes the #115 per-user ledger at user value +0xa0 that the fee-quote helpers sum? Does anything prune it to 14 days?

- Component ID: `fees` (RE-004), issue [#3913](https://github.com/lalalune/hyperliquid-source/issues/3913).
- Target release and full SHA-256: Linux x86-64 node #115, 105,896,032 bytes,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Source commit / reference commit: main `5de5e7f0fb` at packet start (after `../RE-004-i3913-quote-volume-trees`).
- Claim status:
  - **observation**: instruction bytes, FDE extents, direct call sites, and every interpreted
    output in [cases.tsv](cases.tsv);
  - **inference**: the names (ledger, cell, token key, extra credit, credit);
  - **unresolved**: listed under Results.
- Scope included: the two functions that write the ledger the quote helpers read
  (`../RE-004-i3913-quote-volume-trees` asked who writes and who prunes it):
  - `0x3c1a3f0..0x3c1a50b`, word 0 of the cell (only direct caller `0x44896f0`, site `0x4489b71`);
  - `0x3c1a250..0x3c1a3eb`, word 1 of the cell and the second map at fee state `+0x138` (only
    direct callers in `0x3c1ae50`, sites `0x3c1b29b` and `0x3c1b315`);
  - the hybrid-map entry `0x3cd7aa0..0x3cd7e79` and value accessor `0x3f14bc0..0x3f14cc9` they
    call, and the referral selector `0x3c17390..0x3c17590` run on the result.
- Scope excluded: the vacant path of the user map (`Entry::or_default` `0x4717c50` is hooked on
  the occupied path only); the second map as a tree; the other writers of the same ledger
  (`0x3c10000`, `0x3c1ae50`, `0x2bed270`, `0x54c6f10`, `0x54c7b10`); byte identity.

Coordinates are ELF virtual addresses. An FDE range is an unwind extent, not a source boundary.

## Reproduce

From the repository root, Python 3.12, Rust 1.95.0:

```sh
python3 -B research/work-items/RE-004-i3913-referral-ledger-writers/verify.py
cargo +1.95.0 test --offline --locked --manifest-path src/node115-fees/Cargo.toml --test referral_ledger_emulation
(cd research/work-items/RE-004-i3913-referral-ledger-writers && sha256sum -c MANIFEST.sha256)
```

`verify.py` interprets the pinned bytes with `tools/x86_115.py`. It never executes the binary and
takes about 3 seconds with the controls. `--write` regenerates `cases.tsv`, which the Rust test
reads; without it the file must equal the regenerated text. [offline.log](offline.log) holds
both outputs.

## Evidence

### How the cases run

Each case lays out a fee state, one user value whose ledger at `+0xa0` is a deque or a height-1
B-tree, and the 20-byte user key. It calls `0x3c1a3f0` or `0x3c1a250` (System V: state, user key
pointer, u64 key, amount) once or several times, then `0x3c17390` (state, user key pointer).

- **Hooked, with argument checks:** the user map of the fee state (hash `0x4717440` on state
  `+0xe8/+0xf0`; probe `0x3ee6280` on state `+0xc8`; `0x4717c50`, which must receive the occupied
  entry of the state `+0xb0` map; get `0x4716f00`). All of them return the same user value.
- **Also hooked:** allocator slots `0x64df480`, `0x64df4a0` and `0x64df588` (bump allocator);
  memcpy, memmove, memset and memcmp (`0x64dfb50`, used on the second map's 20-byte keys); the
  overflow report slot `0x64e4ea8`, which logs its Location and returns; the panic slots, which
  stop the case.
- **Target code:** everything else, which is 34 functions and 2,822 distinct instructions. This
  includes the deque search, the insertions, the deque-to-tree and tree-to-deque conversions,
  the B-tree step `0x37c6220`, and the second map's entries `0x3cd5840`/`0x3f171d0` and
  `0x3cd0da0`/`0x3f14f20`.

### Layout (observations)

- **Ledger.** A deque of 56-byte rows, each a u64 key followed by a 48-byte cell (`0x3f14c8f`
  `imul $0x38`, `0x3f14c96` `add $8`). Alternatively a B-tree, marked by `i64::MIN` in the first
  word (`0x3cd7ac9`), with cells at node `+0`, parent `+0x210`, u64 keys `+0x218`, parent index
  `+0x270`, length `+0x272` and edges `+0x278`. These are the 56-byte rows that
  `../RE-004-i3913-quote-volume-trees` read.
- **Key.** The key is the third argument, passed by value (`0x3c1a4b9`). The entry compares it
  unsigned (`0x3cd7d85` `cmp`, `0x3cd7d8d` `seta`). The only caller of `0x3c1a3f0` passes the
  word at `+0x58` of its first argument (`0x4489b3e` `movq 0x58(%r13),%r12`, where `r13` is the
  writer's `rdi`). It is not a date, and no case or instruction here compares it with one.
- **Second map** (state `+0x138`). It holds 56-byte rows: a 20-byte user key, 4 bytes of padding,
  and an inner hybrid map of 16-byte rows (u64 key, u64 amount).

### Interpreted observations (27 cases, [cases.tsv](cases.tsv))

Every case equals an independent model in `verify.py`:

- **Kind policy.** A tree with fewer than 32 rows becomes a deque before the lookup, even when the
  key is present. A deque that lacks the key and holds 64 rows becomes a tree. Nothing else
  changes the kind. Cases: deque 63 absent stays a deque of 64; deque 64 absent becomes a tree
  of 65, under both writers; tree 31 present or absent becomes a deque; trees of 32 and 40 rows
  stay trees, including a full-leaf split.
- **Cells.** A missing key gets a zeroed cell inserted in key order. Unsigned order holds: key
  `2^63 + 1` lands between `2^63` and `2^64 - 1`.
- **`0x3c1a3f0`.** Adds the amount to word 0. It creates the cell even for an amount of 0.
- **`0x3c1a250`.** Does nothing for an amount of 0: no call, no cell. Otherwise it adds the amount
  to word 1 and to the second map's `(user, key)` amount.
- **Saturation.** Every add saturates with one report: Location `0x6493948` for word 0 and
  `0x6487460` for word 1 and the second map.
- **Words left alone.** Words 2 to 5 of every cell, and every other row, are unchanged.
- **No eviction.** Seventy distinct keys written one at a time, in shuffled order, into an empty
  ledger all remain. The ledger is a tree of 70 rows afterwards.
- **The selector.** `0x3c17390` sums word 0 of every row, saturating with a report at
  `0x646e990`, and returns the state's rate (`+0x88`) while `sum >> 8 <= 0x9502f8`:
  - word-0 credits that bring the sum to exactly `(0x9502f8 + 1) * 256 - 1` keep the discount;
    one more unit drops it;
  - a word-1 credit of `2,500,000,000` leaves the discount unchanged;
  - seventy keys past the cutoff drop the discount.

### Writers of the same ledger (call-site observations, not interpreted here)

All nine direct calls of the entry `0x3cd7aa0` are insert-or-get calls followed by `0x3f14bc0`:

- `0x4489b71` (`0x3c1a3f0`) and `0x3c1a327` (`0x3c1a250`), interpreted above;
- `0x3c10834` and `0x3c1093e` in `0x3c10000` add to word 0 (`0x3c10841..0x3c10852`,
  `0x3c1094b..0x3c1095c`);
- `0x3c1af32` and `0x3c1b0fb` in the distributor `0x3c1ae50`;
- `0x2bed98a`, `0x54c76a1` and `0x54c82a1` take key 0 (`xorl %edx,%edx`) on a ledger at
  `+0xa0` of another record and add cell word 5 to word 1.

None of the nine removes a row. This packet does not search for a removal routine for this map
type.

### Controls

Each of these 7 one-byte mutations changes a recorded output:

- tree demotion limit 32 → 31 (`0x3cd7ad2`);
- deque promotion limit `0x3f` → `0x40` (`0x3cd7c0f`);
- new cell not zeroed (`0x3f14bef`);
- the zero-amount test of `0x3c1a250` inverted (`0x3c1a254`);
- the carry test of `0x3c1a3f0` inverted (`0x3c1a4d2`);
- the word-1 add made a subtract (`0x3c1a33c`);
- the ledger pointer `+0xa0` → `+0xa8` (`0x3c1a4ad`).

`verify.py` also checks 10 FDE extents, 17 byte facts and the direct callers of `0x3c1a3f0`,
`0x3c1a250` and `0x3cd7aa0`.

## Correction to earlier packets

`../RE-004-i3913-quote-volume-trees` called the row key "an 8-byte date" and the ledger the
user's "volume window". It also left open whether a pruner keeps 14 days. The bytes show a
u64 key supplied by the caller, ordered unsigned. Rows are only ever added, and the selector
sums all of them. So the referral volume is cumulative over every key, not a 14-day window.
That packet's interpreted outputs are unchanged; only these names and the open question change.
`src/node115-fees/src/referral_volume.rs` already models the ledger as `TokenVolumes` keyed by
u64, and stated that "no conversion policy is inferred". This packet supplies that policy.

## Implementation and comparison

- New `src/node115-fees/src/token_ledger.rs` (MIT, independently written):
  - `token_entry`, the #115 entry policy over `referral_volume::TokenVolumes`, with the limits
    from `daily_credit`;
  - `credit_cumulative`, the word-0 step of `0x3c1a3f0`;
  - `touch_for_credit`, the effect of `0x3c1a250` on the representation.

  `referral_volume.rs`, `daily_credit.rs` and `credit.rs` are unchanged.
- New test `src/node115-fees/tests/referral_ledger_emulation.rs`. It replays all 27 cases on two
  models at once:
  - `token_ledger` with `TokenVolumes`: kind after, word-0 rows in order, and reports;
  - the existing `credit::FeeLedger`: word 0 and word 1 per key, second-map amounts, and reports
    per op.

  It then runs the existing `ReferralTracker::active_discount` on the resulting ledger and checks
  the interpreted discount. All 27 cases agree. The representation limits 31/64, 33/64, 32/63
  and 32/65 are each refuted by at least one case.

## Results and limitations

| Measure | Value |
| --- | --- |
| Cases | 27, all returning; outputs SHA-256 `b2a26a693cd09c2eb322ba698ddf140b241fe8781b8cf20b83c4dc64fc12bae7` |
| Target code run | 34 functions, 2,822 distinct instructions |
| Model agreement | 27 / 27 (Python model), 27 / 27 (Rust, both models plus selector) |
| Controls | 7 / 7 instruction mutations; 4 / 4 refuted Rust limit pairs |
| `cases.tsv` SHA-256 | `345f44ae70d187856b47164ad491d3266c5970739a93a280200d7888fce10738` |

No progress gate is requested. This packet adds no byte window and makes no identity claim.

Unresolved:

- What the key denotes. It is the `+0x58` word of the perp writer's first argument, `token_key`
  in `credit.rs`. Its meaning is not established here.
- Whether any routine outside the nine entry calls removes ledger rows. No removal search was
  done.
- The vacant user path of `0x4717c50`, and so the default ledger of a new user, is hooked.
- `0x3c10000`'s two word-0 credits and the three key-0 transfers are not interpreted here.
