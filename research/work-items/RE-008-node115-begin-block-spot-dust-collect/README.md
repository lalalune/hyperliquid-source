# RE-008 #3919: node #115's spot period step 0x3bf6950 groups the dust selections by token

- Component ID: exchange (issue #3919, `begin_block` item).
- Target release and full SHA-256: Linux x86-64 hl-node #115,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Source commit: origin/main after PR #12703. No reference source.
- Claim status: the shape and order of the returned map, the per-token
  running total and the ring/tree switch are observations from running the
  target's instructions from 0x3bf6950's entry. The role of the running total
  (an overflow guard whose totals are dropped at 0x3bf8bdc..0x3bf8ca3) is read
  from the disassembly; that the totals are not used elsewhere is an
  inference from that drop and from the returned value. "Dust" is the
  inference of RE-008-node115-begin-block-spot-dust-select.
- Scope included: 0x3bf6950 (FDE `[0x3bf6950, 0x3bf92b9)`) run from its entry
  to its return with user rows: the spot meta clone, the parallel collection
  0x3c6e0e0 (sequential arm), the per-user selection 0x38d9ee0, the fold
  `0x3bf7b70..0x3bf8a6b` (0x3cd0da0, 0x3f14f20, 0x45595b0, 0x388eaf0,
  0x34cc660, 0x456fb70) and the drops.
- Scope excluded: the book's best prices 0x46dfb90 (stub returning the case's
  bid and ask; RE-006-best-price-22f6370); rayon's parallel arms (the
  registry reports zero threads); the elapsed-time log at 0x3bf8b70 (taken
  only when the log level word 0x64f01d8 is set; it is 0 here); what
  begin_block does with the returned map (its loop `0x54acf10..0x54ae021`);
  panics of the selection under the collector.

## Reproduce

Python 3.12, standard library only; the binary is read as data and never
executed.

```sh
P=research/work-items/RE-008-node115-begin-block-spot-dust-collect
python3 -B $P/verify.py --check          # about 5 s; writes nothing
cargo +1.95.0 test --offline --locked --manifest-path src/exchange/Cargo.toml --test begin_block_spot_dust_collect_115
sha256sum -c $P/MANIFEST.sha256          # from the repository root
```

`verify.py --save` regenerates
`src/exchange/tests/data/begin_block_spot_dust_collect_115.tsv`; `verify.log`
is the output of `--check`.

## Method

`verify.py` calls 0x3bf6950(out, spot clearinghouse, &now, chain byte, book
holder), the arguments begin_block passes through slot `0x64e78c8` (spot
period gate packet), in the whole-call World of RE-006 with the rayon worker
of RE-008-node115-begin-block-prune-user-states (WorkerThread::current
0x5bbd780 reports a registry of zero threads, so the collector 0x3c6e0e0 and
its splitter 0x3ec0620 run sequentially). Only 0x46dfb90 is stubbed.

Inputs: a standalone 0x600-byte spot clearinghouse with the meta at `+0x10`
(universe Vec, 32-byte rows, quote token at `+0x8`, all 0) and `+0x28` (token
Vec, 0x158-byte rows: sz decimals `+0x48`, wei decimals `+0x49`, spot index Vec
`+0x50` holding the token's own index, deploy time `+0x120`), the native token
at `+0x0`/`+0x8`, the opted-out set at `+0x5c8` and the user rows at `+0x370`
(Vec {cap, ptr, len} of 0x70-byte rows: balances L1Map in small form at `+0x0`,
user at `+0x58`), every book given the same bid and ask, exchange time
2024-01-01 00:00:25. Users are 20 equal bytes, written as their first byte.

The result at `out` is read as an L1Map<u64, L1Map<[u8; 20], u64>>:

- small form: VecDeque {cap, ptr, head, len}; outer rows 40 bytes (token,
  inner map), inner rows 32 bytes (user, 4 bytes padding, amount);
- B-tree form: {i64::MIN, root, height, len}; outer node: values (32 bytes)
  at `+0x0`, parent `+0x160`, keys `+0x168`, parent index `+0x1c0`, length
  u16 `+0x1c2`, edges `+0x1c8` (the key scan at 0x3bf8462..0x3bf84cd reads the
  same offsets); inner node (allocated at 0x3bf86e0, 0x140 bytes): parent
  `+0x0`, amounts `+0x8`, users `+0x60` (stride 20), length u16 `+0x13e`,
  edges `+0x140`.

`verify.py` walks both forms in order and requires each level sorted and the
tree lengths equal to the stored lengths.

24 cases: no users; one user; three users and three tokens; nothing
selected; the skipped and opted-out users; the native token; token 0; a hold;
the per-token running total that fits, reaches exactly 2^64 - 1, wraps (with
the user rows in either Vec order), wraps on the third of three users, wraps
and is followed by a small amount, wraps for one token and not another;
Testnet; 63, 64, 65 and 80 tokens for one user; 63, 64, 65 and 80 users of
one token (user rows in descending order). Token 1 of the overflow cases has
size decimals 0 and wei decimals 19, so totals up to 10^19 - 1 qualify, and
the books are (1, 1).

## Observations

1. The selections of 0x38d9ee0 are made in user-row (Vec) order (the
   `visited` column) but folded in user order: the collector keeps them in an
   L1Map by user. The fold reads it at `0x3bf7b70..0x3bf7c96` (ring rows of
   0x38 bytes or tree iteration 0x3904f30) and, per user, its selection map
   in token order (`0x3bf7df1..0x3bf7e93`, 16-byte rows or 0x3908620).
2. For each (token, amount): 0x3cd0da0 / 0x3f14f20 give the token's running
   total (a map at `rsp+0x148`, entry inserted with 0); `add` at 0x3bf7eb6
   and `jb 0x3bf89ee` at 0x3bf7ebb: when the sum wraps, a value tagged 0xc3
   is built and passed to 0x3d08df0 (842 B, a drop that switches on the tag)
   and the pair is skipped, leaving the total
   as it was. Otherwise the total is stored and `(user, amount)` is inserted
   into the token's group. Cases `sum-wrap` and `sum-wrap-rows` drop user
   0x91 for either row order; `sum-wrap-later-small` keeps a later small
   amount; `sum-other-token` drops 0x91 for token 1 only.
3. The result is `token -> (user -> amount)`, both levels sorted. A level is
   a ring of up to 64 rows; inserting a 65th key turns it into a B-tree
   (outer map: the result of 0x45595b0, then `cmp $0x3f, len; jbe` at
   0x3bf8162 / 0x3bf8168, and 0x388eaf0 builds the tree; the inner map does
   the same at 65 users). This
   is `SMALL_CAPACITY_THRESHOLD = 64` of `node115_base::l1_map`.
4. Nothing is selected: the result is the empty ring `{0, 8, 0, 0}`.
5. The totals map is dropped before the return (`0x3bf8bdc..0x3bf8ca3`); the
   function returns `out` holding only the groups.

## Results

24 cases: 21 non-empty results, 3 empty; 4 with a B-tree level (tokens-65,
tokens-80, users-65, users-80). Vectors sha256 in `verify.log`. Rust:
`exchange::spot_dust::collect_spot_dust` (in `src/exchange/src/spot_dust.rs`)
returns `L1Map<u64, L1Map<[u8; 20], u64>>`; the test
`src/exchange/tests/begin_block_spot_dust_collect_115.rs` renders every result
with the map forms and compares all 24 lines. Mutation check run by hand:
replacing the `checked_add` skip with a wrapping add fails the test on
`sum-wrap`.

Controls in `verify.py` (branch inverted in the target bytes, line compared):

| Jcc | Case | Result |
|---|---|---|
| `jb` total wraps `0x3bf7ebb` | `sum-wrap` | differs (empty) |
| `jb` total wraps `0x3bf7ebb` | `sum-fits` | differs (empty) |
| `jbe` outer ring length `0x3bf8168` | `tokens-64` | differs (tree) |
| `jbe` outer ring length `0x3bf8168` | `one-user` | differs (tree) |
| `jbe` outer ring length `0x3bf8168` | `tokens-65` | same (tree either way) |
| both | `no-users` | same |

No byte window, identity or gate change is claimed.

## Next question

What begin_block's loop `0x54acf10..0x54ae021` does with this map: per token
group, the calls after 0x51e06d0 (the conversion of the selected amounts,
"Spot Dust Conversion" in the ledger status list).
