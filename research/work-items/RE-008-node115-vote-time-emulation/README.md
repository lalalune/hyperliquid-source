# RE-008: #115 vote path `0x2e07a00`: pacing gate, drift and earliest vote time, emulated

- Component ID: `consensus` (acceptance issue #3926), task RE-008.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Base commits: `13d77f4c8` (emulation), `600a93835d` (vectors V43..V46, Rust comparison),
  `9d1b5c9ae6` (vote time through `RoundState`), `f20daf2ba1` (packed block time in
  `PendingBlockHeader`), `fa3c1d496d` (parent time order over ancestor chains, V47..V70); the
  genesis bound's own date comparison `0x2e07e93`, V71..V74, C18 and R20..R22 (review fix,
  `fcc70df016`); the tree form of the pending map, T01..T76, C19..C21 and L01..L06
  (`06c0be3005`); keys that differ only in byte 31, V75..V79, T77..T82, C22..C29 and R23,
  R24 (review fix of `06c0be3005`, `eecdb21a5a`); the batch loop with `0x2e1f740` executed,
  V80..V89, T83..T92, C30..C49 and R25..R29 (this update).
- Claim status: observations from interpreting the target bytes with stubbed callees. Helper
  names (chrono `signed_duration_since`, time addition) and the packed date encoding are
  inferences that the executed helpers and the `.rodata` table support.
- Scope: `0x2e07a00..0x2e08745` (3,397 B, FDE-exact) from entry, with the drift helper
  `0x1567ba0` and `0x162a290`, the time addition `0x1570f30` with `0x15ed960`, `0x162a9a0` and
  `0x16290d0`, the vote data builder `0x59608b0`, the block clone `0x2e32e60`, the ancestor
  walk `0x2e20b00`, the signed vote wrapper `0x2786530`, the queue push `0x2e223f0`, the
  pending ring search `0x24c5ba0` (477 B, FDE-exact) and, for the tree form, the B-tree
  iterator `0x238f9a0` (555 B) and lookup `0x243cbb0` (202 B, both FDE-exact), and the
  per-hash batch check `0x2e1f740` (613 B) with its ring searches `0x24c87d0` and `0x24c4f90`
  (455 B each, FDE-exact) executed.
  Recording stubs stand in for hashing (`0x57e8d40`), signing (`0x1588750`), the stake set
  lookup (`0x595e5c0`), membership (`0x4d3e310`), proposer selection (`0x595cb30`), the lazy
  read `0x1560a40`, the request helper `0x2e20050` (records the reason and hash, returns no
  message), drops, `free` and `memcpy`; `memcmp` (GLOB_DAT slot `0x64dfb50`) is a byte
  comparison returning -1, 0 or 1. Only V80..V89 put transaction hashes in a block (item
  10); none reaches the second batch loop at `0x2e080b6`. V01..V46, V71, V73 and V74 have a zero parent hash;
  V47..V70 and V72 link the candidate to one or two ancestors stored in the pending ring
  (or, in V65 and V70, missing from it). T01..T74 repeat V01..V74 with the pending map in
  its tree form (`+0x2c0 = 0x8000000000000000`, one leaf); T75 and T76 repeat V68 and V65
  over a two-level tree with filler blocks (`tree.tsv`). V75..V79 and T77..T82 give every
  key the same 31 zero bytes, so byte 31 alone orders them (item 9).

## Reproduce

Python 3.12.3, Capstone 5.0.7 (decoder in `tools/x86_115.py`), rustc/cargo 1.95.0.

```sh
p=research/work-items/RE-008-node115-vote-time-emulation
python3 $p/verify.py            # re-derives the four TSV files; fails on drift
python3 $p/verify.py --print    # the vote table only
cargo +1.95.0 test --offline --locked --manifest-path src/node115-consensus/Cargo.toml \
  --test vote_time_vectors
python3 $p/rust_controls.py     # 29 model mutations, each must fail the replay
(cd $p && sha256sum -c MANIFEST.sha256)
```

`verify.py --write` regenerates the four TSV files. The binary is only read. The shared
machine refuses the 32-bit `cvtsi2sd` (`f2 0f 2a c6`) at `0x1567bcd`. The shared decoder also
stopped at `movmskps r32, xmm` (`0f 50 c1`) in `0x2e20b00` until 220d93a97d taught it that form
with the same lane sign-bit result, and at `shld r/m64, r64, cl` (`48 0f a5`) in `0x15ed960`
until e8c0cda104 taught it that form with the same CL-count left shift. `facts.tsv` therefore no
longer lists the two `movmskps` sites or the `shld` site at `0x15eda7e`; vote, tree and control
vectors are unchanged. `verify.py` handles the remaining sites locally and lists them in `facts.tsv`; this packet does not modify `tools/x86_115.py` (RE-003 pins its digest). `rust-controls.log`
is the retained output of `rust_controls.py`.

## Evidence

The state starts from the constructor values of `0x2e1b6b0`
(`RE-008-node115-certified-fifo-emulation`): earliest vote time `+0xb90` and clock `+0xb9c`
at 1970-01-01 00:00:00 (`0xf6401a:0:0`). V01, V02, V15 and V16 keep both; the other vectors
move the clock (default 2026-12-16 00:01:40), and V03..V10 and V46 also the earliest vote
time. The last voted round `+0xae8`, current round `+0xae0`, committed round `+0x380`,
zero-hash round `+0x388` and the pacing byte `+0xbd4` are inputs. The block is a ring element
of `+0x2c0` (capacity `+0x2c0`, buffer `+0x2c8`, head `+0x2d0`, length `+0x2d8`; 0x198-byte
elements: a 32-byte key, then a 0x178-byte block: QC tag `0x8000000000000001` at `+0x18`, QC
at `+0x20` with round `+0x50`, `f38` `+0x58`, `f40` `+0x60` and parent hash `+0x68`, time at
`+0x110`), sorted by key in logical order (`ring` column: capacity/head). Every changed byte
of a 0x1000-byte state window must be `+0xae8`, `+0xb90` or the queue length `+0x3d0`. The
`order` column lists the time comparisons in execution order: `p` for each entry at
`0x2e07eeb` (against a found parent) and `g` for each entry at `0x2e07e7d` (zero parent hash,
against `0xf6401a:0:0`).

1. Pacing gate `0x2e07a14..0x2e07a4b`: the vote stops, with no call and no write, when the
   clock is earlier than the earliest vote time, compared as (date `setl` signed, second
   `setb` unsigned, nanosecond `jae` unsigned). Equal times pass (V01, V06, V46). A later
   field rejects (V03..V05, V09 inside leap seconds). A negative date (year -1) is earlier
   than 1970 (V08; C01 makes it unsigned and fails V08); an out-of-range second `0x80000000`
   compares unsigned (V10; C02).
2. `+0xae0 <= +0xae8` (V11, V12) or `<= +0x380` (V13) stops the vote. A block whose QC round
   plus one is not the current round is not a candidate (V14).
3. With a zero parent hash the block time must exceed 1970-01-01 00:00:00 (`0xf6401a`,
   `0x2e07e86..0x2e07f31`): equal is rejected after the block hash (V15), one nanosecond later
   passes (V16). `0x2e20b00` then needs `+0x388 == +0x380` (V17 drops the set and stops). The
   date has its own comparison, `cmpl %esi, 0x110(%rbp)` at `0x2e07e8d` and signed `setle`
   at `0x2e07e93` (`40 0f 9e c6`; an unequal date jumps to the shared `testb` at
   `0x2e07f36`), so year -1 (`0xffffe01b`) is before 1970 and rejected, for the candidate
   (V71, `g`) and for an ancestor above the committed round whose child passed the parent
   order (V72, `p,g`). An equal date continues at the parent order's `setbe` `0x2e07f14` and
   `ja` `0x2e07f2f`, so a second or nanosecond of `0x80000000` compares unsigned and passes
   (V73, V74, stopped by the stake error).
4. A stake lookup error (V18) is released and stops the vote; non-membership (V19) and the
   timeout byte `+0x8d0` (V20) stop it too. All three call the lazy read `0x1560a40`
   (`0x2e08569`), which the drift exit skips.
5. Drift: `0x1567ba0` returns `|0x162a290(block time, clock)|` as f64 seconds (`secs +
   nanos / 1e9`, `.rodata 0x458d50`, abs mask `0x450180`, non-finite gives 0.0), and
   `ucomisd 0x459518 (3.5); ja` rejects. Exactly 3.5 s passes in both directions, across
   midnight and across a year end (V21, V23, V25, V27); 3.500000001 s is rejected (V22, V24,
   V26, V28), as is one day in the past (V29, 86400.0). `0x162a290` follows chrono: years
   split by floor division by 400 (`imul 0x51eb851f`, sign corrections), days as 146,097
   (`0x23ab1`) per cycle plus `365 * y`, the leap-day table entry for `y` (`lea` of `0x46bcaa`
   at `0x162a2e0`, `movzx` at `0x162a2e7` and `0x162a33f`; 401 bytes equal to
   `(y+3)/4-(y+99)/100+(y+399)/400`) and the ordinal, times 86,400 (`0x15180`), then seconds of
   the day, plus one second when the block has the later second and the clock is inside a
   leap second (`0x162a352..0x162a386`). A clock at `59 s + 1.5e9 ns` is therefore 3.5 s
   before `63 s` (V30, passes) and 3.500000001 s before `63 s + 1 ns` (V31, rejected); without
   that rule (C11) both would be 1 s smaller. Across midnight from `86399 s + 1.5e9 ns` the
   rule does not apply (V32 2.5 s, V33 rejected). Day counts: one day across the end of the
   leap year 2024 and of the common year 2100 (V43, V44, 86400.0), 157,054 days from 1970 to
   2400 (V45, 13569465600.0) and 719,893 days from the clock in year -1 to 1970 (V46,
   62198755200.0). Reading the table one entry later (C12) changes V43 and V45.
6. Vote: the vote data from `0x59608b0` carries the block round (QC round plus one,
   saturating), the QC round and the set round (`f38` when `f38 + 1 == f30`, else `f40`; V39,
   V40). The stake lookup and the proposer query receive the set round; the proposer round
   is the QC round plus two, saturating (V40: `u64::MAX`). On a proposer error (V41) the error
   is released and nothing is written. Otherwise `+0xae8` becomes the block round
   (`0x2e08523`) and `+0xb90` becomes the clock plus the f64 at `0x459038` (0.05) when
   `+0xbd4` is set, or plus 0.0 (`0x2e08546..0x2e08672`, helper `0x1570f30`). The results
   equal the arithmetic of `0x2e19920`: `00:01:40.05` (V06), unchanged without pacing (V34),
   the next day `00:00:00.04` (V35), staying in a leap second `59 s + 1.55e9` (V36), leaving
   it to `60 s + 0.01e9` (V37) and `NaiveDateTime::MAX` past `+262142-12-31` (V38). The vote
   message (tag `0x8000000000000001`, `0x178` bytes) is pushed to the queue at `+0x3c0`.
7. Parent order: with a nonzero parent hash the ring form calls `0x24c5ba0`
   (`VecDeque::binary_search_by` over the 32-byte keys with `memcmp`, the back slice tried
   first when the ring wraps); an `Err` result (`testb $1, %al` at `0x2e07eab`) or an index
   at or past the length goes to `0x2e08282`, which calls `0x2e20050` with reason 4 and the
   parent hash (V65: `request:4:77`, no time comparison). A found parent's time
   (`+0x110/+0x114/+0x118`) is compared at `0x2e07eeb..0x2e07f48` with the child's as signed
   date (`setle` `0x2e07f08`), unsigned second (`setbe` `0x2e07f14`) and unsigned nanosecond
   (`ja` `0x2e07f2f`, shared with the genesis bound); only a strictly later child continues,
   with the parent as the next cursor (`0x2e07f51`). Equal times reject (V48, V55), one
   nanosecond decides (V49, V50), the second decides over a smaller nanosecond (V51) and the
   date over a smaller second (V52). Leap seconds are compared as stored: `23:59:60.5`
   (`86399 s + 1.5e9`) precedes the next day (V53), `86399 s + 1e9` follows
   `86399 s + 999999999` (V54, V56) and `59 s + 1.5e9` precedes `60 s` (V57). Before 1970: a
   parent on `1969-12-31` precedes a child at `0xf6401a:0:0` (V58, which votes at the epoch),
   year -1 precedes 1969 as a signed date (V59) and not the reverse (V60). A parent above the
   committed round meets the genesis bound itself (`p,g`): before 1970 it rejects after its
   child passed (V61), at `0xf6401a:0:1` it passes (V62). A second of `0x80000000` compares
   unsigned (V63 rejects), a nanosecond of `0x80000000` too (V64 passes to the stake error).
   The walk compares every edge above the committed round (V68 `p,p,g`; V69 stops at the
   second edge with equal times) and ends at a parent on the committed round without looking
   up its own parent (V70, `p`, whose grandparent is missing). A wrapped ring (V66, capacity
   2, head 1) and a parent key below the candidate's (V67) give V47's result.
8. Tree form (`tree.tsv`). Three sites compare `+0x2c0` with `0x8000000000000000` and take the
   ring path only when it differs (`facts.tsv` `dispatch`): the candidate scan (`jne`
   `0x2e07aa6`; the tree path builds an iterator at `rsp+0x80`, std's `btree_map::Iter` by its
   shape, from root `+0x2c8`, height `+0x2d0` and length `+0x2d8` and calls `0x238f9a0` at
   `0x2e07cc3`), the parent lookup (`jne` `0x2e07e5d`; `0x243cbb0(state+0x2c8, hash)` at
   `0x2e07e6e` returns the block or 0) and `0x2e20b00` (called with `state+0xb8` at
   `0x2e0808b`; `jne` `0x2e20c50` on `+0x208` of it, else its own inlined B-tree search with
   `memcmp` at `0x2e20ca3`). A node holds up to 11 keys of 32 bytes from `+0x0`, the parent
   pointer at `+0x160`, 0x178-byte blocks from `+0x168`, the u16 parent index at `+0x1190`, the
   u16 key count at `+0x1192` and, in an internal node, edges from `+0x1198`: the displacements
   of sixteen instructions in the three routines (`facts.tsv` `node_*` rows) give these
   offsets. The emulated nodes follow them, with the root's parent None. All 82 tree vectors
   end exactly as their ring vectors (exit, time comparison order, last voted round, earliest
   vote time, drift, message and every stub call); no tree vector reaches `0x24c5ba0` (`via`
   column), and `verify.py` also requires that no ring vector reaches `0x238f9a0`, `0x243cbb0`
   or `0x2e20c6c`. T75 (13 blocks) and T76 (12) put a filler key in the root: the scan descends
   edge 0, climbs back through the parent pointer and index to the root and descends edge 1
   before it reaches the candidate; the lookups of `0x77` and `0x22` (in `0x243cbb0` and
   `0x2e20b00`) descend edges 1 and 0, and T76's absent `0x77` fails in the leaf below the root
   and goes to the request with reason 4, as V65 does. The model's `pending_blocks`
   (`BTreeMap<[u8; 32], PendingBlockHeader>`, `voting.rs`) has no form, so the Rust replay of
   the ring vectors also stands for the tree vectors.
9. Key width (review fix). V01..V74, T01..T76 used keys of 32 equal bytes, so the first byte
   decided every key comparison and a 1-byte `memcmp` gave the same results. In V75..V79
   every key is 31 zero bytes followed by its key byte (`prefix` column `00`, `key_of`), so
   the parent hash is also zero in its first 31 bytes. V75, V76 and V77 are V47, V65 and V67
   with such keys. V78 is V68 with the parent `00..40` between fillers (`fill` column: key
   byte, QC rounds and time; QC round 1 and a zero parent hash) in a ring of capacity 10 and
   head 7: front slice `10,22,30`, back slice `38,40,48,4b,50,60`. `0x24c5ba0` compares the
   back slice's first key (`0x24c5bd9`), halves the back slice for `00..40` (`0x24c5d16`,
   last probe `0x24c5d44`) and the front slice for `00..22` (`0x24c5c76`, `0x24c5ca6`). V79
   is V65 with the absent parent `00..44` inside the back slice `40,48,4b,50,60`. Each ends
   as its uniform twin (`TWINS`: V78 as V68, V79 as V65), the requested hash aside; requests
   now record the whole hash. T77..T81 repeat V75..V79 in one leaf and T82 repeats V78 over
   13 blocks, whose root key `00..48` sends the lookups of `00..40` and `00..22` down edge 0
   by byte 31 alone; all end as their ring vectors. The parent hash zero test at
   `0x2e07e21..0x2e07e48` reads both 16-byte halves (C29).

10. Batch loop (`0x2e07d67..0x2e07dc1`). Before the parent lookup of each block it walks
   (the candidate, then each ancestor above the committed round) the vote path hashes the
   block (`0x57e8d40` at `0x2e07d62`, digest at `rsp+0x1f8`) and calls
   `0x2e1f740(state+0xb8, hash)` (`0x2e07db3`) for each 32-byte hash of the block's Vec at
   `+0x8` (pointer) and `+0x10` (length). A zero result jumps to `0x2e07f73`, which calls
   `0x2e20050` with reason 3 and the block's digest (`0x2e07f8f`), so the vote stops at the
   first missing hash. `0x2e1f740` searches the map at `state+0x280` first: `neg`/`jno` at
   `0x2e1f75e` takes the ring search `0x24c87d0` (0x78-byte elements: key and a 0x58-byte
   value; it returns element `+0x30`) unless the tag is `0x8000000000000000`, else its own
   B-tree search (key count `+0x532`, edges `+0x538`, value cursor from `+0x120` stepping
   `0x58`, so key i returns `node+0x178+0x58*i`, the value at `+0x168` plus 0x10). On a miss
   it searches `state+0x2a0` (tag test `0x2e1f889`; ring `0x24c4f90` over 0x68-byte
   elements, returning element `+0x20`; B-tree key count `+0x482`, edges `+0x488`, values
   from `+0x168` stepping `0x48`), else returns 0 (`facts.tsv` `batch_map` rows). The `order`
   column records each return at `0x2e07db8`: `t1:`/`t2:` with the key byte of the entry
   whose value pointer came back, `t0:` with the byte of the hash sought. All keys have the
   00 prefix. V80 (first ring), V81 (second ring after a first-ring miss), V84 (first map a
   two-level tree, the hash in a leaf) and V85 (both trees, found in the second) find the
   hash and stop at `0x2e20b00` (`+0x388` = 7); V82 (rings) and V86 (trees) miss and end
   with `request:3` and the block digest; V83 stops at its second of three hashes
   (`t1:40,t0:44`); V87 has no candidate hash and a missing hash in its parent, checked after
   the parent lookup (`p,t0:44`). V88 and V89 search a wrapped ring (capacity 5, head 3:
   front slice `40,44` at physical 3, 4, back slice `48,4c,50` at 0..2) in the first and in
   the second map for `40` (front slice; the halving step compares `44` first), `4c` (back
   slice; `0x2e1f740` adds the head and subtracts the capacity, `0x2e1f857`/`0x2e1f973`, so it
   returns physical 1) and the missing `4a` between `48` and `4c` (`t1:40,t1:4c,t0:4a`, then
   `request:3`). T83..T92 repeat V80..V89 with the pending map in tree form.

`controls.tsv`: forty-nine single-instruction mutations each change 1 to 164 vector
outcomes (the counts include the tree vectors):
signed and unsigned comparisons of the pacing gate, the equal-time pass, the last voted
bound, the strict time order (genesis and parent equality, C05), the inclusive 3.5 s bound,
the pacing byte sense, the timeout byte, the next leader offset, the non-finite branch of
`0x1567ba0`, the leap-second rule and the leap-day table address of `0x162a290`, the date
signedness of the parent order (C13 at `0x2e07f08`: V59, V60) and, separately, of the
genesis bound (C18 at `0x2e07e93`: V71, V72), the second and nanosecond signedness the two
share (C14: V63, V73; C15: V64, V74), the ring search result flag (C16: 29 vectors), the
direction of the binary search step in `0x24c5ba0` (C17: V67..V69), the two form dispatches
(C19 `jne` -> `je` at `0x2e07e5d`: 63 vectors of both forms; C20 at `0x2e07aa6`: 164), the
search direction of `0x243cbb0` (C21 `cmp $1` -> `cmp $-1` at `0x243cc32`: 28 tree vectors),
the length `0x20` of each `memcmp` that compares pending keys, cut to `0x1f` (C22..C26 at
the five sites `0x24c5bd9`, `0x24c5c76`, `0x24c5ca6`, `0x24c5d16`, `0x24c5d44` of
`0x24c5ba0`: V78/V79, V77/V78, V76, V78 and V79; C27 at `0x243cc09` in `0x243cbb0`: T77, T78,
T80..T82, T90; C28 at `0x2e20c99` in `0x2e20b00`: T77, T80, T82, where the search returns the
first key of the node and the walk loops until the step limit), and the parent hash zero
test reading its first half twice (C29 at `0x2e07e26`: V75..V79, V87, T77..T82, T90). Keys that
agree in their first 31 bytes compare equal under any length from 1 to 31, so 0x1f stands
for every shorter length. Before the fix no length mutation of these sites changed a vector.
For the batch loop: the form tests of `0x2e1f740` inverted (C30 `jno` -> `jo` at
`0x2e1f761`: V80, V83, V84, V88; C31 at `0x2e1f88c`: V81, V85, V89), its two B-tree `memcmp`
lengths cut to 31 bytes (C32 `0x2e1f7c9`: V84..V86; C33 `0x2e1f8e9`: V85, V86), the five
`memcmp` lengths of each ring search cut to 31 bytes (`0x24c87d0`: back slice's first key
C40 `0x24c8809`, front halving C41 `0x24c88a3`, front last probe C34 `0x24c88d0`, back
halving C42 `0x24c8933`, back last probe C43 `0x24c895e`; `0x24c4f90`: C44 `0x24c4fc9`, C45
`0x24c5063`, C35 `0x24c5090`, C46 `0x24c50f3`, C47 `0x24c511e`; C34: V81..V83, C35: V82,
V83, C40..C43: V88, C44..C47: V89), the value strides 0x58 and 0x48 (C36 `0x2e1f7e0`: V84;
C37 `0x2e1f901`: V85; another value pointer comes back), the ring index wrap `cmovae` ->
`cmovb` (C48 `0x2e1f857`: V80, V83, V88; C49 `0x2e1f973`: V81, V89), the loop's result test
inverted (C38 `0x2e07dbf`: all twenty batch vectors) and reason 4 for the request (C39
`0x2e07f8f`: V82, V83, V86..V89); each also changes the vectors' tree twins.
Six model controls (L01..L06) move one node field of the emulated tree each (keys, blocks,
key count, parent pointer, parent index, edges) and each changes at least one tree vector;
the last four change only the two-level vectors T75, T76 and T82 (in a single leaf an unwritten key count reads as
`0xa5a5`, and both the lookups and the scan, which stops at the map length `+0x2d8`, still
meet the stored keys first).

Correction (review of `f20daf2ba1` and `fa3c1d496d`): those commits gave the genesis bound as
a (signed date, second, nanosecond) comparison and said C13..C17 pin the date signedness, but
C13 mutates only the parent order's `setle` at `0x2e07f08`. No vector of V01..V70 reached the
genesis bound with a negative date: `setle` -> `setbe` at `0x2e07e93` changed none of them,
and the model with that date compared unsigned still passed all 135 `node115-consensus`
tests. The signed reading was right; V71..V74, C18 and R20..R22 now pin it.

Correction (review of `06c0be3005`): that update said the tree and ring vectors validate the
32-byte key search and cited the `memcmp` length at `0x243cc09` for the key width, but every
key was 32 copies of one byte (`on_request` even required that form), so the first byte
decided each comparison: cutting the length at `0x243cc09`, `0x2e20c99` or any of the five
sites of `0x24c5ba0` to one byte changed none of the 150 vectors. The 32-byte reading was
right; V75..V79, T77..T82, C22..C29 and R23, R24 now pin it (item 9).

## Implementation and comparison

`HotStuffVoteState::try_vote` (`src/node115-consensus/src/voting.rs`), with
`try_vote_from_store` and `try_vote_with_requests`, now takes `&mut RoundState` and no
`now_nanos`: the pacing gate compares `RoundState::clock` (`+0xb9c`) with
`RoundState::min_vote_time` (`+0xb90`) as packed tuples, the round gate reads
`RoundState::last_voted_round` (`+0xae8`), and a vote writes `last_voted_round` and
`min_vote_time = packed_add_subsecond(clock, pacing ? 50 ms : 0)`, the function
`advance_round` (`0x2e19920`) uses, so the earliest vote time one path writes is the value
the other reads. `HotStuffVoteState` no longer has `last_voted_round`, `min_vote_time_nanos`
or `vote_pacing_enabled`, and `VoteEmitted` reports `new_min_vote_time` as a packed time. The
block time is `PendingBlockHeader::time`, the packed `NaiveDateTime` of block `+0x110`
(date, second, nanosecond) as the target stores it, so times before 1970, inside a leap
second and up to `+262142-12-31` reach the vote path unchanged. The genesis bound is
`time <= PACKED_UNIX_EPOCH` and the parent order `child.time <= parent.time`, both as
(signed date, second, nanosecond) tuples like `0x2e07e86..0x2e07f48`: the dates by the two
`setle` at `0x2e07e93` (V71, V72) and `0x2e07f08` (V59, V60), the second and nanosecond by
the shared `setbe` `0x2e07f14` and `ja` `0x2e07f2f` (V63, V64 for the parent, V73, V74 for
the genesis bound). The drift is
`packed_duration_since(block time, clock)` in `round_progression.rs`: `packed_day_number`
(the cycle, table formula and ordinal of `0x162a290`) and chrono's leap-second rule in exact
nanoseconds, rejected above 3.5e9. `drift_nanos` saturates at `u64::MAX`.
`packed_from_unix_nanos` converts Unix nanoseconds to the packed form with chrono's year
flags for tests that keep Unix time; it is not a target routine. The former
`unix_duration_since` (Unix nanoseconds against the packed clock) is gone with the Unix
field.

`tests/vote_time_vectors.rs` replays `vote.tsv`: for all 89 vectors it builds the block
with `PendingBlockHeader::from_block` from the emulated packed block time and its `txs`,
inserts the stored ancestors of `chain` under their keys with their own QC rounds, times and
parent links (the nearest with `parent_txs`), and the blocks of `fill` with a zero parent
hash, all keyed as `prefix` gives and all hashing to the stub's digest (the pending ring's
layout has no model counterpart). It runs `try_vote_with_requests` over a `BatchStore` whose
primary and fallback maps (`+0x1c8`, `+0x1e8` of `state+0xb8`, the model's projection of
`0x2e1f740`) hold the keys of `first` and `second` in the given form (V88 and V89's ring
wrapped as in the target: capacity 5, head 3, so `VecDeque::as_slices` splits it 2 + 3), with a request sink
that records each (reason, hash) and returns no message as the stub does, and requires the
exit, every emulated request in order (whole hash), the missed hash of a `MissingTxBatch`
(the `t0:` entry of `order`), the whole `RoundState` afterwards (only `last_voted_round`,
`min_vote_time` and, after a vote, `outbound` may change), the stake and proposer call rounds in order, and the vote's
block, QC and set rounds, hash byte and recipient. Wherever the target reached `0x2e0849c`
it also requires the f64 rebuilt from the model's duration to have the emulated bits. V38
(block and clock on `+262142-12-31`) now votes through `try_vote` and writes
`NaiveDateTime::MAX`. The parent order is the model's `child.time <= parent.time` on
`(i32, u32, u32)` tuples; the `MissingParentBlock` of V65, V76 and V79 must name the whole
hash of the emulated request. A second test shows the f64 and nanosecond comparisons agree within 1,000 ns of both
boundaries. A third test round-trips every representable packed time of the vectors and the
year ends 2027, 2029, 2031, 2099 and 2399 that `0x16290d0` produced in the advance packet
(A45..A49) through `packed_from_unix_nanos`. `rust_controls.py` applies 24 single-statement
mutations of the model (pacing comparison, date and second signedness, last voted bound,
genesis time, 3.5 s bound, leap-second rule, leap days, set round, next leader, both writes,
pacing byte; for the parent order an equal time passing, unsigned dates, signed seconds,
signed nanoseconds, a walk that stops after the first parent and a missing parent reported
as an incomplete chain; for the genesis bound unsigned dates, signed seconds and signed
nanoseconds, whose replays first fail at V71, V73 and V74; R23 and R24, the parent lookup of
the time order and the ancestor walk comparing only the first 31 key bytes, first fail at
V78; for the batch loop R25..R29: only the candidate's hashes checked (V87), the second
map never searched (V81), reason 4 or the batch hash in the request (V82), the ring searches
of the batch maps comparing 31 key bytes (V82)) and each fails the replay
(`rust-controls.log`).

Existing tests were moved to the joined API: `vote_batches.rs`, `vote_stakes.rs`,
`vote_order.rs`, `vote_certificate.rs`, `vote_drift.rs` (now with a packed clock and a
leap-second case) and the unit test in `voting.rs`. With the packed field, test fixtures
that keep Unix nanoseconds convert them with `packed_from_unix_nanos`, and the two
`compare.rs` replays of `RE-008-node115-hotstuff-vote-and-qc` (`proposal-prefix-watermark`,
`timeout-proposal-ancestry`) store `PACKED_UNIX_EPOCH` where they stored 0; both reproduce
their retained `trace.log` and `compare.log` unchanged.

## Results and limitations

- 89/89 vectors run to a classified exit; 92/92 tree-form vectors equal their ring vectors;
  5/5 late-byte vectors equal their uniform twins; 49/49 target mutations and 6/6 layout
  controls are detected. V01..V79 and T01..T82 keep their earlier results.
- Rust: 89/89 vectors replayed through `try_vote_with_requests` with matching exits,
  requests, round state, calls and votes (37 votes, V38 included; each writes the earliest
  vote time, 36 change it and V02 rewrites the epoch); all 46 emulated drift values match bit
  for bit; 29/29 model mutations are detected; `cargo test` for `node115-consensus` passes.
- A vote also joins `RoundState::outbound` (`6b7127070f`); the replay requires exactly that.
- Stubs stand in for hashing, signing, the stake set, membership, proposer selection and the
  request helper, so their own semantics are not checked here; the hashing stub returns the
  same digest for every block, so ancestors are linked by ring key and a reason-3 request
  names that digest whichever block missed a hash. Batch values are zero and only the
  returned pointer is checked. No vector reaches the second batch loop
  (`0x2e080b6..0x2e082ea`), so the found batch's `state+0x128` key lookup (`0x243cac0` or
  `0x24c9aa0`), the call through slot `0x64e8688`, the ancestor set and `state+0xd8` checks
  and the 5,000,000-byte sum are not covered here, nor does an ancestor with found hashes
  reach `0x2e20b00`'s set insertion (`0x2e20e41..0x2e20fbb`, memcmp `0x2e20e99`, insert
  `0x1c89780`). The emulated trees have at most two levels and are built directly, not by
  insertions, so splits, merges and the conversion between the two forms are not covered.
  No byte-window registration or progress gate is claimed.

Next question: once every hash of the candidate is found, what does the second batch loop
`0x2e080b6..0x2e082ea` decide: the key `(+0x18, +0x20, +0x30)` of the returned batch looked
up in `state+0x128`, the result of slot `0x64e8688(state+0x300, hash, batch)`, the ancestor
set from `0x2e20b00` and `state+0xd8`, and the sum of `[batch+0x38]+0x20` against
5,000,000?
