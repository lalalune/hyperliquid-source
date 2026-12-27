# RE-011: Join the node #115 SSTORE and SLOAD paths to their storage databases and journal undo

- Component ID: `evm` (HyperEVM execution, issue #3918, task RE-011).
- Target release and full SHA-256: node #115, `artifacts/node/115/hl-node`,
  105,896,032 bytes, `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
  Coordinates are ELF virtual addresses; window ends are exclusive.
- Source commit / reference commit: verified on origin/main
  `d0c7f02711601759ed75c3f90ad8613edb18efcb`; the executed-code validation on
  origin/main `5773ecec3ceb128afa2cc183d01a81c2bc13e678`; the full-model SLOAD
  replay (review fix) on `a6acb6aae63989deb1f48cfdadbbaf5744d88a12`; the
  code-byte controls that reach the crate (review fix) on
  `f22ec6d8cdeafae21c8224fc2f1f5207bc288158`. The
  names in `src/node115-sstore-journaled/lib.rs` are not all our own: the
  variants of `Entry` and their fields `address`, `target`, `had_balance`,
  `old_balance`, `from`, `to`, `balance`, `previous_nonce`, `key` and
  `had_value` are those of revm's `JournalEntry` (revm-context-interface
  19.0.3, `src/journaled_state/entry.rs`), and `NotExisting`, `Touched` and
  `StorageCleared` are those of `AccountState` in revm-database 15.0.2. An
  earlier version said that no upstream source was used and that the names come
  from the embedded panic path. The path names only the file, so that is
  withdrawn. 30 of the 573 code lines of `lib.rs` equal lines of `entry.rs`,
  all of them such names; the statements differ. revm is MIT
  ([license](LICENSE-revm-MIT)). The names are labels: no check depends on them.
- Claim status: **observation** for every address, instruction, relocation,
  table entry, Location record and literal below (re-derived by `verify.py`);
  **reconstruction compared with retained real-code rows** for the loaders,
  stores and handlers; **reconstruction compared with executed #115 code**
  (interpreted by `tools/x86_115.py` with stubbed callees, see "Executed-code
  validation") for the cache database `0x5441fe0` with its account
  constructors, the folding reads `0x43c89a0`/`0x43c8f80`, the undo arms
  of `0x5be3400` for tags 2, 8 and 9 (the first version of this packet
  implemented them from their instructions only) and the SLOAD handlers
  `0x2993ff0`/`0x2993bd0`; **inference** for role names (SLOAD, cache
  database, account state names, "spec >= 3", "cold", "skip").
- Scope included: both native SSTORE families from opcode table to database,
  cold and missing slots, skip, store failure, the database read behind a miss,
  the undo of the three journal tags the path writes, and the SLOAD handlers of
  both tables (status, gas and stack effects, composed with loader A over its
  retained rows). Excluded: the static (warm) SLOAD and SSTORE gas charged
  outside the handlers (now mapped by `RE-011-node115-dispatch-static-gas`:
  SLOAD 50/200/800/100 by spec set, SSTORE 0), physical hashbrown layout and growth, allocation failure, the state backend
  reads `0x3d48970`/`0x3d48700` themselves, account and code handling in
  `0x5be5c20`/`0x5be5980` beyond the state byte and code hash, other journal
  tags, and the log, depth and watermark parts of the checkpoint revert.

## Prior work and what is new

Merged packets map the handlers `0x2994990`/`0x2994490` with cost `0x299f910` and
refund `0x299f680` (`RE-011-sstore-gas-refund-115`), store `0x2977910` with loader
`0x4e33680` (`RE-011-storage-warm-cold-115`, database read stubbed at
`0x5441fe0`) and loader `0x433bcf0` with its inline read
(`RE-011-storage-cache-load-115`). `RE-011-node115-sstore-warm-source` implements
only the warm-resident path. `RE-011-journal-revert-write-115` reconstructs the
`0x29710e0` traversal with the applier `0x5be3400` stubbed, and
`RE-021-blake2b-lookup-115` lists the applier's arms. New here: the cache
database behind loader A and the reads behind it; proof that the two families
differ only in the loader the store calls; the frame binding of the undo to the
store's host fields; and one Rust implementation of the whole path compared
with all 12,800 retained rows of the three packets plus 1,700 composed cases.

## Reproduce

Linux x86-64, Python 3.12.3, Capstone 5.0.7, Rust 1.95.0, from the repository root:

```sh
python3 research/work-items/RE-011-node115-sstore-journaled-db/verify.py
python3 research/work-items/RE-011-node115-sstore-journaled-db/emulate.py --check
python3 research/work-items/RE-011-node115-sstore-journaled-db/mutation_controls.py --check
cargo +1.95.0 test --offline --locked --manifest-path src/node115-sstore-journaled/Cargo.toml
cargo +1.95.0 test --offline --release --locked --manifest-path src/node115-sstore-journaled/Cargo.toml
cargo +1.95.0 clippy --offline --locked --all-targets --manifest-path src/node115-sstore-journaled/Cargo.toml -- -D warnings
cargo +1.95.0 fmt --manifest-path src/node115-sstore-journaled/Cargo.toml -- --check
sha256sum -c research/work-items/RE-011-node115-sstore-journaled-db/MANIFEST.sha256
```

`verify.py` (about 45 s) authenticates the digest, 11 windows (3,182 bytes, 733
rows) decoded from their FDE starts, 167 facts and 26 corruption controls, checks
the Rust `KECCAK_EMPTY` bytes against the binary, regenerates the four projected
vector files and rejects 3 retained-row corruptions, then regenerates the five
emulated vector files and requires each of 18 code-byte controls to be recorded
by the generator (no generator check may stop it) and to change them.
`--binary-only` skips the vectors. `project_vectors.py` rewrites the projected
vectors (`--check` compares); they come from the pure model functions of
`tools/re11_storage_warm115.py`, `tools/re11_storage_cache_load115.py` and
`tools/re11_sstore_gas115.py`, each case bound to its retained row.
`emulate.py` rewrites the emulated vectors (`--check` compares and runs the
controls). The node binary is never executed: `emulate.py` interprets #115
instruction bytes from the authenticated ELF with `tools/x86_115.py`.

## Evidence

**Reachability.** Family A: eth_call request adapter `0x2a098b0` (`0x2a0aa67`) and
`0x2a05ac0` (`0x2a05af7`) call driver `0x2962aa0`, whose `0x2962fd5` loads opcode
table `0x6441210`; slot `+0x55*8` (`0x64414b8`) is handler `0x2994990`. Family B:
end-block function `0x2c70160` calls `0x29a9e60`/`0x29aa110` (`0x2c70648`,
`0x2c70714`), which call driver `0x29a1290` (`0x29a9f04`, `0x29aa1b4`); `0x29a1535`
loads table `0x6441f00`, whose slot `0x64421a8` is handler `0x2994490`. The
handlers call stores `0x2977910` (`0x2994a8e`, `0x2994ada`) and `0x2977cd0`
(`0x299458e`, `0x29945da`). The stores call loader slots `0x64e6d90` -> `0x4e33680`
(`0x2977b04`) and `0x64e6d98` -> `0x433bcf0` (`0x2977ec4`).

**Twins.** Handlers (1,271 bytes, 288 instructions each) and stores (948 bytes,
212 each) match instruction for instruction: equal bytes, equal internal branch
offsets and equal external targets everywhere except the store calls and the
loader slot. One Rust `load` reproduces the retained rows of both loaders, given
the database each one reaches on a miss.
Store host fields: account map `+0x338` (items `+0x350`, seed `+0x358`), journal
`+0x288` (length `+0x298`), access list `+0x2e0`, transaction id `+0x390`, database
`+0x398`.

**Family A database.** Loader A skips the read for a created account
(`0x4e33c52`, zero at `0x4e33cca`), otherwise calls `0x5441fe0(out, *db, &address,
&key)` at `0x4e33cb4`; the dword `+0x78` compare at `0x4e33c65` has no flag reader.
`0x5441fe0..0x54423ba` (986 bytes) is a cache over a reader at `+0x90`, with an
account map at `+0x18` (0xa0-byte buckets, `0x54421d3`):

| State | Result |
| --- | --- |
| cached account, cached slot | cached value (`0x5442102`, `0x544223d`) |
| cached account, state byte bit 0 clear (`0x5442132`, `0x5442136`) | zero, no read, no insert (`0x544213e..0x5442145`) |
| cached account, bit 0 set | storage read `0x43c89a0` (`0x5442263`), insert into 64-byte slot buckets (`0x54422b6`, `0x54422f8`) |
| new account, basic read `0x43c8f80` (`0x544204e`) is None | `0x5be5c20`: state byte 0 (`0x5be5d0b`), code hash = literal `0x4585a0` (keccak256 of empty input), value zero; account inserted |
| new account, Some | storage read (`0x5442076`), `0x5be5980` sets state 3 (`0x5be5b3c`), slot insert `0x4ef8600`, account inserted (`0x54420d9` -> `0x5442165`, `0x5442216`) |

**Folding reads.** `0x43c89a0..0x43c8b17`: account read `0x3d48970`; tag 2 drops
the error payload and returns zero (`0x43c89de`); tag 0 returns zero (`0x43c8a1d`);
otherwise storage read `0x3d48700` with descriptor `+0x1230` (`0x43c8a26`,
`0x43c8a5e`), tag 2 dropped to zero, odd tag found (`0x43c8ab3`), else zero.
`0x43c8f80..0x43c90c5` returns Some only for tag 1 (`0x43c902d`), with two words,
a u64 and zeroed code fields (`0x43c90aa`). Loader B inlines the same read: two
identical account-read arms chosen by the `+0x78` dword (`0x433bfad`; calls
`0x433bfd7`, `0x433c075`) join at `0x433c0b2`; storage read `0x433c105`, odd test
`0x433c18c`, zero at `0x433c154`. Neither family can return a database error.

**Undo.** Frame `0x296e2b0` records checkpoint words from host `+0x280`, `+0x298`,
`+0x2b0` (`0x296e4ed..0x296e4fb`), sets `r12 = host+0x270` (`0x296e52f`) and calls
`0x29710e0(r12, &checkpoint)` at `0x296eb7e` and `0x296f08f`. So the revert's
journal length `+0x28` is the store's `+0x298` and its map `+0xc8` the store's
`+0x338`. `0x29710e0` reads spec `+0x126`, cuts the length first (`0x2971159`),
walks newest first (`0x297118e`, `0x29711f9`) and passes `spec >= 3`
(`0x29711ab`, `0x29711b0`) to `0x5be3400` (slot `0x64e6d68`). Table `0x942248`
maps tag 2 -> `0x5be358e`, 8 -> `0x5be3915`, 9 -> `0x5be3536`.

| Tag | Undo | Missing account / slot panics |
| --- | --- | --- |
| 2 touched | skip when flag set and address is `0x...03` (`0x5be359f..0x5be35b6`); else clear status bit `0x04` (`0x5be35d0`) | `entry.rs:326:41` |
| 8 storage changed | entry `+0x38..+0x58` -> slot present (`0x5be3963..0x5be3977`) | `entry.rs:408:22` / `411:22` |
| 9 storage warmed | slot cold byte = 1 (`0x5be3585`) | `entry.rs:395:22` / `398:22` |

The Location file string at `0x44eb67` (89 bytes) is
`/home/ubuntu/hl/code_Mainnet/z_vendor/revm-context-interface/src/journaled_state/entry.rs`.

**SLOAD handlers.** Slot `+0x54*8` of table `0x6441210` (`0x64414b0`) is
`0x2993ff0..0x2994402` and of table `0x6441f00` (`0x64421a0`) is
`0x2993bd0..0x2993fe2`, each 1,042 bytes and 236 instructions from its FDE
start. The two are byte-identical except for 8 bytes in four RIP
displacements: `+0x93` and `+0x1c0` both name the seed slot `0x64dfa78`;
`+0x30e` and `+0x374` call loader slot `0x64e6d90` (A, `0x29942fe`,
`0x2994364`) or `0x64e6d98` (B, `0x2993ede`, `0x2993f44`). Observed rules
(A addresses):

| Condition | Result |
| --- | --- |
| stack length `+0x30` is 0 | `0x2c` (`0x29943ff`), nothing else read |
| spec byte `+0x1a9` <= 6 (`0x2994025`) | no gas read; account absent from map `+0x338` (items `+0x350`) -> `0x36`; loader with skip 0 (`0x2994362`); `dl` 2 -> `0x36`; else top = slot `+0x20` (`0x29943b3`) |
| spec > 6 | price = `[[host+0x250]+0xc8]`, gas = `+0x188`; account absent -> `0x20`; skip = gas < price (`setb` `0x29942ac`); `dl` 2 -> `0x20`; `dl` bit 0 (`0x2994389`): gas -= price, borrow -> `0x20` with nothing written (`0x2994391`), else gas stored (`0x2994397`); top = slot `+0x20` |

The loader block at `rsp+0x18` is the store's: {account = bucket `+0x18`,
host `+0x288`, `+0x2e0`, `+0x398`, dword `+0x390`, interpreter address
`+0x78`}, with the key copied from the stack top. The account probe uses the store's address
hash and 0xa8-byte buckets. The handlers change only the top word and the gas
word; the static part of the SLOAD price is charged elsewhere.

## Implementation and comparison

`src/node115-sstore-journaled` (MIT, edition 2024, no dependencies, Cargo.lock
from cargo 1.95.0) provides `load`, `store`, `execute_with`, `execute`,
`sload_with`, `sload`, `CacheDb`, `StateDb`, `state_storage`, `state_basic`,
`revert_entry` and `revert_to` over
`BTreeMap` accounts and slots. Store writes are not undone by later handler
failures, as natively.

`project_vectors.py` regenerates the three merged case streams and requires
every case to reproduce its retained `cases.tsv` row (inputs, evaluated result,
storage-table digests, store-call events). Eight Rust tests then replay:

| Test | Cases | Checked |
| --- | --- | --- |
| family A loader and store | 3,400 | dl or 0x61-byte result, slot, journal, status, reads |
| family B loader over `StateDb` | 4,200 | dl, slot, journal, read order |
| handlers A and B | 5,200 | status, stack length, gas, reserve, spent, refund, store key/value/skip |
| composed family A | 1,700 | handler outputs and store effects, over the case stub and a fresh `CacheDb` |
| four unit tests | - | `0x5441fe0` rules, folding reads, undo arms, faults and newest-first order |

Composed cases feed each family-A store case through the handler model with
parameters from stream `re11-node115-sstore-journaled-compose` (skip consistent
with the store case). Vector outcomes: family A loads dl 0/1/2 = 580/534/586,
stores 637 failed and 1,063 stored (558 cold); family B dl = 1,319/1,611/1,270;
handler statuses `0x00` 1,703, `0x20` 1,284, `0x25` 704, `0x28` 195, `0x2c` 396,
`0x36` 711, panics 207; composed 1,157 store runs. These 8 tests, the SLOAD
row composition and the 5 emulated replays below pass in debug and release.
`mutation_controls.py` applies 32 binary-derived rule changes (original
refresh, created-account zero, skip, tags 2/8/9, skip gate, failure status,
modern cutoff, cold surcharge, reserve, folding, cache bit 0 and insertion,
revert flag and order, address exemption, not-existing balance, basic-read
nonce, tag-8 target field; SLOAD failure status, cutoff, skip gate, cold charge
before spec 7, warm charge, skipped push, pushed field, absent-account
lookup); each fails at least one of the crate's 19 tests (`mutations.json`;
14 here, the 3 dispatch tests of `RE-011-node115-dispatch-static-gas`, the
account-arm replay of `RE-011-node115-undo-account-arms` and the state-read
replay of `RE-011-node115-state-read-tags`).

## Executed-code validation

`emulate.py` runs #115 code with `tools/x86_115.py` over synthetic memory
images and records every effect; `tests/emulated.rs` replays the records
against the crate.

- Real code: `0x5441fe0` with its map entries `0x4ef7ce0` (accounts) and
  `0x4ef7a20` (slots) and constructors `0x5be5980`/`0x5be5c20`; `0x43c89a0`,
  `0x43c8f80`; `0x5be3400` through jump table `0x942248` with lookups
  `0x5be2230`/`0x5be2350`; the SLOAD handlers `0x2993ff0` and `0x2993bd0`. The four `fs:[-0x578]` instructions of the
  constructors (`0x5be5a36`, `0x5be5a4d`, `0x5be5c8b`, `0x5be5ca7`), which the
  shared decoder does not accept, are bound to their bytes and pre-decoded as
  accesses to a synthetic TLS word.
- Stubs, arguments checked: state reads `0x3d48970` (receiver reader `+0x20`)
  and `0x3d48700` (reader `+0x1230`, argument {key, address}) return scripted
  results, logged in call order; slot insert `0x4ef8600` (only into the fresh
  empty map), reserves `0x4efcfc0`/`0x5be4ac0` (only at growth 0), `memcpy`
  (GLOB_DAT `0x64df508`, lengths 0x88/0x8c), `sdallocx` `0x635de30`, the boxed
  error drop and panic entry `0x1680c10` (Location decoded); behind the SLOAD
  handlers the loaders `0x4e33680`/`0x433bcf0` (argument block, key and a
  zero-extended skip byte checked; scripted `dl` with clobbered upper `rdx`
  bits and a slot pointer, unmapped when `dl` is 2). Seed init
  `0x1770b40`, lazy init `0x5be5ffa` and Arc drop `0x5bde820` must not run.
- Memory: hashbrown tables built with the binary's folded-multiply hashes
  (`fold(fold(a1^g, a0^s)^a2, g)`, `fold(fold(k1^g, k0^s)^k2, k3^g)`) over a
  synthetic `.bss` seed `0x64ffe90`; GOT slots from `.rela.dyn`; small, full,
  tombstoned and dense 32-bucket tables, the latter ordered so the probed key's
  first group holds no EMPTY byte; pool addresses and keys that differ in one
  byte with equal control bytes force full-key compares.
- Checks inside the generator: decoded tables (mirror bytes, h2, items,
  growth), error-payload drops (sub-tag 2 calls the boxed drop, sub-tags >= 3
  free a nonzero capacity), the default-code Arc count (+1 per not-existing
  account), database bytes outside the account map, for the undo arms a heap
  diff that allows only fields the vector records (status byte; each slot's
  original, present value, transaction id and cold byte; the crate compares
  them all, and the arms change only status, present and cold), and for
  the SLOAD handlers one that allows only the gas word and the stack top.
- What the vectors record (so that patched code reaches the crate rather than
  stopping at a generator check): a word, code hash or nonce outside the pools
  as `x<hex>`; a cache call that reads or writes the null page (below
  `0x1000`, a native SIGSEGV) as `fault`, which ends its case; and for each
  family-A row the skip flag handler A passed to its loader. The unpatched
  code yields no `x` value and no fault; the four other vector files are
  byte-identical to the previous version.

| Vector file | Cases | Target result |
| --- | --- | --- |
| `emulated-reads.txt` | 234 storage, 13 basic | value or Option, read order, drops |
| `emulated-cache.txt` | 1,580 caches, 3,475 calls, 3,365 reads | value per call, reads with arguments, final cache |
| `emulated-undo.txt` | 1,580 entries | status/slots after undo or panic Location |
| `emulated-sload.txt` | 3,000 (1,500 per table) | loader call with key and skip, status, gas, top |
| `emulated-sload-rows.txt` | 1,700 family-A load rows | handler A with the row's loader result: status, gas, top, skip flag passed |

Cache read paths per call: none 1,217, `A` 1,450, `AS` 386, `AA` 123,
`AAS` 299. Undo outcomes: tag 2 ok 356 / `326:41` 164; tag 8 ok 198 /
`408:22` 157 / `411:22` 154; tag 9 ok 207 / `395:22` 173 / `398:22` 171.
Instructions executed: `0x43c89a0` 96/96, `0x43c8f80` 68/68, `0x4ef7a20` 96/96,
`0x4ef7ce0` 97/97, `0x5be2230` 70/70, `0x5be2350` 71/71, `0x5441fe0` 208/220
(not: third-group jumps `0x544233f`/`0x5442376` and the unwind pads
`0x544238d..0x54423b4`), `0x5be5980` 99/129 and `0x5be5c20` 61/81 (not: lazy
and seed initialisation, refcount abort, last-reference drop, unwind pads),
`0x5be3400` 94/416 (dispatch and arms 2, 8, 9 only), `0x2993ff0` and
`0x2993bd0` 236/236 each. SLOAD outcomes (spec <= 6 / > 6): success
802 (loader byte 0 or 1, no charge) / 728 (117 with skip set and byte 0);
`0x2c` 185 / 206; account absent `0x36` 384 / `0x20` 468; byte 2 `0x36` 39 /
`0x20` 174. Byte 2 without skip (86 cases) and a cold byte with skip (14, the
borrow exit) are outside the native loaders' contract; they are scripted to
reach those branches. For the rows, the generator
chooses spec, gas and price so that the modelled rule gives the row's skip
flag, and records the flag the handler passed; results: success 580 (byte 0)
and 534 (byte 1, charged), `0x20` 586 (byte 2), flag equal to the row's in
all 1,700. `tests/journaled.rs` runs the whole model
(`sload` over the row's host and database) and compares the handler outputs
with the executed handler, the recorded flag with the row's and the loader
effects with the row.

The 3,000 executed handler cases are replayed twice. Through `sload_with`, the
test closure models the account lookup from the members column. Through the
full model `sload`, which performs the lookup itself, the host's account map
holds exactly the members the target's map at `+0x338` held: the 852
account-absent cases (384 at `0x36`, branches `0x299419f`/`0x299428b` ->
`0x299436f`; 468 at `0x20`, `0x2994072`/`0x299415e` -> `0x2994309`) and the 391
empty-stack cases need no scripting, and the host and database must stay
untouched; the 1,657 loader calls get the host state that makes `load` return
the scripted byte (a warm resident slot whose original differs from its
present value for 0, a cold miss with one database read for 1, a cold miss
with skip set for 2), and the slot, journal and database reads are checked.
The 100 scripted results outside the native loaders' contract are counted, not
replayed through `sload`. So 2,900 of the 3,000 cases, and all 1,700 rows,
exercise `sload`.

All replays pass in debug and release: the model needed no change, and
`sload_with` matched the executed handlers on its first run. The first version
of this packet credited the 3,000 cases to `sload`, but no committed test ran
`sload` on an absent account: an independent review replaced the lookup
`accounts.get_mut(&address)?` with `accounts.entry(address).or_default()` and
all 13 tests still passed. That mutation is now control 32 and fails the
full-model replay.
The 18 code-byte controls of `emulate.py` (state-bit test, constructor state
bytes 3 and 0, occupied-slot branch, storage odd-tag test, basic-read tag,
account-absent branch, touch mask, precompile literal, cold byte, tag-8
destination; SLOAD spec cutoff, `setb`->`setbe`, cold test bit, old failure
status, pushed half, B underflow status, B skip flag) are each recorded by
the generator and change the emulated vectors;
`mutation_controls.py` regenerates the vectors from each patched binary and
the unchanged crate fails on every one (`mutations.json` lists the changed
files and failing tests). Both scripts now fail if a generator check stops a
control.

Review fix (controls that stopped before the crate). Five controls used to
stop at a generator check, so the crate was never shown to see them; each now
reaches it:

| Control | Was stopped by | Recorded now as |
| --- | --- | --- |
| occupied slot treated as vacant (`0x5442102` `je` -> nop) | null read: an occupied entry leaves `r13` = 0; with state bit 0 set the vacant path calls the folding read (`0x5442263`) and then loads `[r13]` at `0x544226c` | 260 `fault` calls (bit 0 set) and zero values (bit 0 clear) in `emulated-cache.txt` |
| tag-8 undo high half to `+0x10` (`0x5be3972`) | a mixed present word outside the pool (the patched store lands in the original's high half, also outside the previously allowed diff) | `x<hex>` original and present words in `emulated-undo.txt` |
| SLOAD A modern from spec 6 (`0x2994025`) | the rows' skip-flag requirement | flag 1 where the row has 0, and `0x20`/charged gas at spec 6, in both SLOAD files |
| SLOAD A `setb` -> `setbe` (`0x29942ac`) | the same requirement | flag 1 at gas = price in both SLOAD files |
| basic read tag `cmp eax, 1` -> `0` (`0x43c902d`) | an `0xa5`-filled balance outside the pool | `x<hex>` account info for absent reads and `none` for found ones in `emulated-reads.txt` and `emulated-cache.txt` (this control also reaches the crate through `RE-011-node115-state-read-tags`) |

## Results and limitations

12,800/12,800 projected rows, 1,700/1,700 composed cases, 247 + 1,580 +
1,580 emulated cases and 3,000 + 1,700 executed SLOAD cases match (the 3,000
through `sload_with`, 2,900 of them also through `sload`; the 1,700 rows
through `sload`); 167/167 facts; 26/26 binary and 3/3 row controls rejected;
18/18 code-byte controls recorded by the generator and failing the crate;
32/32 mutations caught.

- The cache database, folding reads and undo arms are compared with executed
  #115 code under stubbed callees: the state backends, slot insert, reserves
  and allocator are models, and the scripted reads use only tags 0, 1 and 2.
  `Read` keeps only those tags, the only ones the two reads write
  (`RE-011-node115-state-read-tags` executes the reads and their decoders).
  Family B vectors also map raw tags above 2 with the inline predicates
  (nonzero account tag found, odd storage tag found); no read produces them.
  Undo arms other than 2, 8 and 9 (executed in
  `RE-011-node115-undo-account-arms`) and the revert loop `0x29710e0` itself
  were not executed here.
- Composed cases join two validated models; the twin and call facts bind the
  boundary, but no single evaluation covers handler and store together.
- For the 207 panic rows the retained result confirms a panic with the same
  store call; the fault category comes from the model.
- The `+0x78` dword's meaning and the spec numbering are unknown.
- No component gate is requested.

Next question: the dispatch price (`RE-011-node115-dispatch-static-gas`), the
account undo arms (`RE-011-node115-undo-account-arms`) and the read tag domain
(`RE-011-node115-state-read-tags`) are now executed. With which transient
context does the revert loop `0x29710e0` call `0x5be3400`, and which arms does
an SSTORE/SLOAD revert reach?
