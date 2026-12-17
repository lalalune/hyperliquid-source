# RE-011: Execute the transient-storage arm (tag 10) of the node #115 journal undo dispatcher 0x5be3400, with both table reserves

- Component ID: `evm` (HyperEVM execution, issue #3918, task RE-011).
- Target release and full SHA-256: node #115, `artifacts/node/115/hl-node`,
  105,896,032 bytes, `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
  Coordinates are ELF virtual addresses; window ends are exclusive.
- Source commit / reference commit: origin/main
  `59c87fbdbca343f6c1878588ea5d53b75114eef9`. The only public source used is
  the vendored foldhash 0.2.0 `src/seed.rs`
  (`src/node115-transient-rollback-branches/physical/vendor/foldhash-0.2.0`),
  as the reference formula for the seed check.
- Claim status: **observation** for the caller context and the static facts
  below (disassembly of the authenticated ELF). **Reconstruction compared with
  executed #115 code** (interpreted by `tools/x86_115.py`; only malloc,
  sdallocx, memset and memmove are stubbed) for tag 10. The models under test
  are the maintainer's `src/node115-transient-rollback-branches`, written from
  a static reading of the code and not edited here:
  `Journal::decode`, `restore` and `erase_controls` (`lib.rs`, SHA-256
  `1fef22562ec717ded86da64447ee35342757686150f0ef7b66831b97c104441a`), and
  `rehash::reserve::TransientImages::apply` with `Image::reserve`,
  `Guard::compact` and `slot_release` (`reserve.rs`
  `330fdae2d67a0078ab6661ff0d93c38d35c086e485f1e6d6e4d4926ed12f86f4`,
  `compact.rs` `f417f60fac01bf436769f6909228bda40d30bcc38711e20bad33d94bd4b2ffbf`,
  `rehash.rs` `b4fff667b412478664050eae245657fd9ac033525b409664c16f2c82db1cb20c`,
  `release.rs` `56152e40ef755b0b66d568f4084b784714d8b3a397f67e0aea4a73179f5d6a2a`).
- Scope included: the dispatch of `0x5be3400` through jump table `0x942248`,
  the tag-10 arm `0x5be372b` and every helper it reaches: `0x5be3340`,
  `0x5be2460`, `0x5be2d40`, `0x5be1140`, `0x5be1e70`, `0x5be1fd0`, the outer
  reserve `0x5be16e0` (GOT `0x64e6d78`), the inner reserve `0x5be12a0` (GOT
  `0x64ec280`), the shared in-place rehash `0x5be0cb0`, the rehash callbacks
  `0x5be1b20` (outer) and `0x5be1ba0` (inner) and the address writer
  `0x5be2e00`. Also included is the transient context passed by the revert
  loop `0x29710e0`. Excluded: the allocator and the two imports (stubbed,
  arguments checked), the unwind paths (rehash guard `0x5be1020`, outer drop
  `0x5be0fe0`, landing pads), the seed-block initializer `0x1770b40`, the other
  dispatcher arms (owned by `RE-011-node115-undo-account-arms` and
  `RE-011-node115-sstore-journaled-db`), and the code that writes tag-10
  records.

## Prior work and what is new

The previous version of this packet (`f6cb654a52`) executed the arm and six
helpers on 2,400 cases with both reserves stubbed and compared only the
logical maps (`restore`), the erase control bytes (`erase_controls`) and the
seeds. The `RE-011-node115-transient-rollback-branches` sub-packets
(`address-growth-i3918`, `inner-rehash-i3918`, `rehash-callback-i3918`,
`rehash-unwind-i3918`, ...) read the reserves statically and compared
independently compiled Rust objects; none executes the #115 instructions. The
physical model `TransientImages::apply` had no executed comparison.

New here:

- Both reserves run as real code, with the in-place rehash, both rehash
  callbacks and the address writer, on 1,567 reserves (311 outer, 1,256
  inner; 521 in place).
- The vectors carry the full physical images before and after every case
  (controls, header words, every full bucket), and every allocation and
  release in call order.
- The crate replays every case through `TransientImages::apply` and compares
  the images, the allocation sizes, the releases and the thread state. All
  3,500 cases match.
- Five targeted families reach the paths no random case reached: the
  in-place rehash of inner and outer tables (including moves and swaps), the
  full-group DELETED slot `0x5be20e9` and the small-table wrap fix-up
  `0x5be2214` of `0x5be1fd0` (now 154/154), and the growth wrap fix-up
  `0x5be1a4b`/`0x5be160b` of both reserves.
- The 2,400 random cases keep the RNG stream of the previous version. Their
  records, logical maps, erase rows, seeds and reserve order are identical to
  the previous vectors (checked once against `f6cb654a52`). All 615 of their
  reserves take the growth path; none rehashes in place.

## Which transient context the revert loop passes

- `0x296e2b0` (FDE `0x296e2b0..0x297013f`) sets `r12 = r14 + 0x270` at
  `0x296e52f`. It then calls the revert loop `0x29710e0` with `rdi = r12` at
  `0x296eb7e` and at `0x296f08f`.
- `0x29710e0` (FDE `0x29710e0..0x29712bc`) sets `r14 = rdi + 0xc8` at
  `0x2971147` and `r15 = rdi + 0xf0` at `0x297114e`. It loads
  `rbx = [GOT 0x64e6d68]` (RELATIVE to `0x5be3400`) at `0x2971195`.
- The loop walks the entries from newest to oldest; a tag of 12 stops it
  (`0x29711a5`). The `call rbx` at `0x29711f7` passes `rdi` = a copy of the
  0x58-byte entry, `rsi` = state + 0xc8 and `rdx` = state + 0xf0.
- So the context of the tag-10 arm is host + 0x270 + 0xf0 = **host + 0x360**,
  the map TLOAD `0x2994410` reads (`add rsi, 0x360` at `0x299444d`). This
  caller never passes a null context; the null no-op at `0x5be3772` is still
  executed because the dispatcher accepts one.

## The reserves (static observations, all executed)

Both reserve bodies are 1,083 bytes (FDEs `0x5be16e0..0x5be1b1b` and
`0x5be12a0..0x5be16db`) and differ only in the callback, the drop argument, the
hasher and position-dependent displacements:

- Arguments (checked at every entry): `rdi` = table header, `rsi` = 1,
  `rdx` = header + 0x20 (the seed word), `ecx` = 1. The tag-10 call sites are
  the outer entry `0x5be1fb7` and the inner insert `0x5be2200`; both reserve
  only when `growth_left` is 0.
- In place when `items + 1 <= capacity / 2` (`jbe` at `0x5be1733` /
  `0x5be12f3`): `0x5be0cb0` is called with the callback (`0x5be1b20` /
  `0x5be1ba0`) in `rdx` and the drop `0x5be0fe0` (outer) or 0 (inner) in
  `rcx`. `0x5be0cb0` turns FULL into DELETED and specials into EMPTY with
  `pcmpgtb`/`por 0x454f80` (sixteen 0x80 bytes), mirrors the first group with
  memmove (`ctrl + buckets <- ctrl`, 16 bytes, for 16 or more buckets;
  `ctrl + 16 <- ctrl`, `buckets` bytes, below), then moves each pending entry
  to its first special slot unless that slot is in the same probe group,
  swapping with a pending entry (`0x5be0e44`) or moving into an EMPTY one
  (`0x5be0f3c`).
- Otherwise it grows to `max(items + 1, capacity + 1)` rounded to 4, 8, 16 or
  the next power of two of 8/7 of it; malloc (GOT `0x64df480`, RELATIVE
  `0x6355830`) gets `buckets * 65 + 16`, memset (import, GOT `0x64df750`)
  fills `buckets + 16` control bytes with 0xff, and the rows are rehashed in
  ascending old index order through the address writer `0x5be2e00` (outer) or
  the key hasher `0x5be2d40` (inner). The old buffer is released through
  sdallocx (GOT `0x64df4a0`, `0x635de30`) as `(ctrl - buckets * 64,
  buckets * 65 + 16, 0)`; the empty singleton is not released.
- The callbacks load the seed through three pointers (`[[[rdi]]]`), start a
  fresh foldhash state (sponge length byte 0 at `+0x20`), call the writer and
  fold. The writer always leaves 0x20 or 0x60 in the sponge length
  (`0x5be2e7c`, `0x5be2e9b`, stored at `0x5be2ea6`), so the empty-sponge
  returns `0x5be1b8f` / `0x5be1c0f` / `0x5be1990` / `0x5be1550` never run.

## Execution

`emulate.py` uses the `Env` of `RE-011-node115-sstore-journaled-db/emulate.py`,
which supplies the synthetic `.bss` seed `0x64ffe90` and the per-thread
foldhash state at `fs - 0x578`. Memory holds nested hashbrown images: outer
buckets of 0x40 bytes (address, 4 padding bytes, the inner RawTable header and
the inner seed) and inner buckets of 0x40 bytes (key and value), built with the
binary's folded-multiply hashes.

Stubs, each checking its arguments: malloc allocates exactly the request (one
per growing reserve); memset must fill exactly the new block's control bytes;
memmove must be the mirror copy of the table being rehashed in place; sdallocx
is logged. `rsi` (the account map) is the unmapped pointer `0x7e0000e00`, so
any account access would halt; none occurs. `rcx` is 0 or 1, the domain of the
caller's `setae`.

The shared decoder is not edited. Seven instructions are handled in this
packet:

| Instruction | Address | How it is handled | Executions |
|---|---|---|---:|
| `mov rax, fs:[0]` | `0x5be3809` | reads a cell holding the synthetic thread pointer | 706 |
| `shld rax, r10, cl` / `shld r11, r10, cl` | `0x5be2d78` / `0x5be2e3e` | decoded through their `shrd` twins, run by the shared shld rule | 5,794 |
| `movmskps eax, xmm1` | `0x5be3792` | packs the four dword sign bits | 3,375 |
| `psubq xmm1, xmm0` | `0x5be218d` | subtracts each qword lane modulo 2^64 | 1,395 |
| `bsr r9w, dx` | `0x5be1232` | a zero source (32 times) keeps the 0x1f preset; a nonzero source (434) runs the shared rule | 466 |
| `pcmpgtb xmm, [rsi+rcx(+0x10)]` | `0x5be0d24`, `0x5be0d36`, `0x5be0d58` | signed byte compare | 842 |

The generator rejects the run if any check fails, for every case:

- Heap writes stay inside the transient table images (before or after), the
  context header and the thread hash word; nothing outside the blocks malloc
  returned changes.
- Every new block holds a live table; every release is the buffer of a table
  that was live before and is no longer referenced.
- Every table decodes cleanly: h2 control bytes, mirror bytes, the EMPTY
  padding of tables below 16 buckets, `items` and `growth_left` accounting,
  and every entry is found by its own probe sequence.
- The record is unchanged; a seed is derived at most once, only when an
  address is inserted; the thread state changes only then.

## Cases

| Family | Cases | Image |
|---|---:|---|
| random | 2,400 | the previous version's shapes: empty singleton, roomy, full, tombstoned and dense tables |
| inner-in-place | 200 | target's inner table of 8, 16 or 32 buckets with `items + 1 <= capacity / 2` (40% at the limit) and DELETED until no growth is left |
| inner-no-growth | 100 | as above with more items, so the reserve grows past DELETED entries |
| outer-in-place | 150 | the outer table in that shape; the target address is new in 80% |
| deleted-group | 150 | target's inner table of 32 buckets in an adversarial order with no EMPTY in the key's first probe group, then 1 to 3 of that group's entries turned DELETED |
| wrap | 150 | target's inner table of 4 or 8 buckets with every bucket from the key's home to the end, and bucket 0, full |
| inner-churn / outer-churn | 150 / 100 | 32 buckets filled to 26 or 27 (half in an order that pushes one entry out of its first group), erased as DELETED to at most 13, entries away from home kept first, no growth left |
| inner-grow-wrap / outer-grow-wrap | 50 / 50 | 4 buckets holding two members with new home 7 and one with new home 0, inserted so the growth to 8 buckets meets home 7, then 0, then home 7 again |

## Results

3,500 cases, 1,557,192 interpreted instructions. The vectors are in
`crosscheck/tests/emulated-undo-transient.txt` (40,976 lines, SHA-256
`5ec2fb4ad51b06ab81ec27c71f49228791f33221a036b4d014d086d7c4137b21`).

| Outcome | Cases |
|---|---:|
| null context: no change | 125 |
| zero old value, address absent / key absent: no change | 506 / 278 |
| zero old value, erase writes EMPTY `0xff` / DELETED `0x80` | 408 / 58 |
| nonzero old value, key exists: value restored | 730 |
| nonzero old value, new key in an existing map | 689 |
| nonzero old value, new address: seeded inner map | 706 |

| Reserve | Grow | In place |
|---|---:|---:|
| outer `0x5be16e0` | 116 | 195 |
| inner `0x5be12a0` | 930 | 326 |

The callbacks ran 1,182 (outer) and 1,753 (inner) times, the address writer
1,459 times. As before, `0x5be1fd0` reserves whenever `growth_left` is 0,
before it probes, so a full table reserves even when the key exists, and every
new address starts from the empty template `0x64bf8c8` (RELATIVE to
`0x450150`), so its first insert always grows to 4 buckets.

The crosscheck crate `crosscheck/` (path dependency only) replays every case.
Both tests pass:

- `restore` gives the executed logical maps for all 3,500 cases.
- `TransientImages::apply` gives, for all 3,375 cases with a context, the
  executed outer and inner control bytes, header words and full buckets
  (address, padding, inner header and seed, or key and value), exactly the
  executed allocation sizes and releases in order, and the executed thread
  state. A new address row carries the low dword of the context header in its
  padding (`row[20..24]`), as the model's `table_address` states. The 125
  null cases leave the images unchanged.
- `erase_controls` gives the executed control bytes, mirror, `growth_left` and
  `items` for all 466 erase rows.
- All 706 new-address seeds match foldhash 0.2.0's `RandomState::default`
  (std thread-local branch) with the stack address `rbx = rsp` from
  `0x5be37b7`.
- All 255 other tags decode to `None`.

No divergence was found: the static model of both reserves, of the in-place
rehash and of the physical tag-10 path agrees with the executed code on every
case.

Instructions executed (`emulate.py --check` requires exactly these
unexecuted sets):

| Function | Executed | Not executed |
|---|---|---|
| `0x5be372b..0x5be3a33` (arm) | all of `0x5be372b..0x5be3915` and `0x5be39e4..0x5be3a33` | the third probe-group jump `0x5be3b0c`, the seed-block initializer `0x5be3b0e..0x5be3b20` (block preset to state 2), unwind pad `0x5be3b3a..` |
| `0x5be1fd0` | 154/154 | none |
| `0x5be1140`, `0x5be1e70`, `0x5be2460` | 92/92, 95/95, 67/67 | none |
| `0x5be3340` | 53/54 | `0x5be33bc` |
| `0x5be16e0` / `0x5be12a0` | 240/270 each | capacity overflow (`0x5be1805..`/`0x5be13c0..`), malloc failure (`0x5be1a68..`/`0x5be1628..`), panics and landing pad (`0x5be1adf..`/`0x5be169f..`), nop + empty-sponge finish (`0x5be198e..0x5be1990`/`0x5be154e..0x5be1550`), next probe group of a fresh table (`0x5be1a28..0x5be1a49`/`0x5be15e8..0x5be1609`) |
| `0x5be0cb0` | 185/209 | `mask + 1 == 0` (`0x5be0cd2..`), nop `0x5be0da2`, next probe group and small-table fix-up of the slot search (`0x5be0ec5..0x5be0efd`), landing pad and abort (`0x5be0fbc..0x5be0fd1`) |
| `0x5be1b20` / `0x5be1ba0` | 29/33 each | empty-sponge finish |
| `0x5be2e00` | 38/58 | non-fresh hasher states (sponge length 0x41 or more, nonzero sponge) |
| `0x5be2d40` | 37/63 | entries with a non-empty buffer, which a 32-byte key never reaches |

The next-group probes need a full 16-byte group in a table that is at most
half full after the rehash (a fresh growth table, or an in-place table with at
most `capacity / 2` entries), which needs 16 clustered entries; the 32-bucket
images here hold at most 13 or 28. The in-place fix-up at `0x5be0eec` needs a
full bucket at a higher index than the entry being placed in a table below 16
buckets, where entries never leave their only probe group.

## Code-byte controls

`emulate.py --check` applies eleven in-place patches. The generator records
each one (none is rejected by its checks), each changes the vectors, and each
fails `tag10_undo_matches_executed_0x5be3400` of the unchanged crate.

| Patch | Effect |
|---|---|
| `0x5be3795` `83f00f` → `83f007` | the zero test requires dword lane 3 to be nonzero |
| `0x5be2505` `660f74eb` → `660f74ed` | the outer lookup ignores address bytes 16..20 |
| `0x5be124c` `664183f80f` → `664183f800` | every erase writes DELETED and keeps `growth_left` |
| `0x5be37a6` `f30f6f4f10` → `f30f6f4f08` | the high half of the restored value comes from old + 8 |
| `0x5be3836` `…09a4` → `…09a5` | changes the top byte of the ARBITRARY2 multiplier |
| `0x5be1733` `762b` → `722b` | outer reserve rehashes in place only below half capacity |
| `0x5be12f3` `762b` → `722b` | inner reserve rehashes in place only below half capacity |
| `0x5be1755` `bb04000000` → `bb08000000` | outer reserve: smallest table 8 buckets |
| `0x5be1315` `bb04000000` → `bb08000000` | inner reserve: smallest table 8 buckets |
| `0x5be1abb` `4883c611` → `4883c612` | outer reserve releases one byte more |
| `0x5be20e9` `41bb01000000` → `41bb00000000` | the inner insert forgets the DELETED slot of a full group |

The previous version's erase control (`cmp r8w, 0x1f`, EMPTY up to span 31)
is replaced: its EMPTY markers cut probe sequences, so the new findability
check rejects it in the generator before it reaches the crate.

## Reproduce

Run these from the repository root, with the #115 ELF available to
`tools/x86_115.py` (Python 3.12.3, Capstone 5.0.7) and Rust 1.95.0:

```sh
d=research/work-items/RE-011-node115-undo-transient-arm
python3 $d/emulate.py --check   # regenerate, compare, coverage sets, crate on the committed and 11 control vectors (~2 min)
cargo +1.95.0 test --offline --locked --release --manifest-path $d/crosscheck/Cargo.toml
cargo +1.95.0 clippy --offline --locked --all-targets --manifest-path $d/crosscheck/Cargo.toml -- -D warnings
sha256sum -c $d/MANIFEST.sha256
```

`python3 $d/emulate.py --missing` prints the unexecuted instructions.

## Limits and next step

- malloc, sdallocx, memset and memmove are stubs; the unwind paths (a hash
  that panics, the guard `0x5be1020`, the outer drop `0x5be0fe0`) and the
  allocation-failure and overflow paths are not executed.
- The next-probe-group branches of the slot searches in a fresh or compacted
  table are not reached (see above).
- Memory is synthetic, and the seed's stack address comes from the
  interpreter's stack. Rows of non-full buckets are not compared (their bytes
  are never read for a full bucket's result).
- This packet does not establish whether any other caller passes a null
  context, or which code writes tag-10 records.
- There is no byte-window, registration or progress-gate claim.
- Next step: drive `JournalImage::revert` / `CheckpointOwner::revert_checkpoint`
  of the same model with executed multi-record reverts of `0x29710e0`
  (tag-10 records interleaved with the account arms), so the record order and
  the tag-12 stop are compared on executed code.
