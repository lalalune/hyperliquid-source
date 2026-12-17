# RE-011: Join the node #115 SSTORE path to its storage databases and journal undo

- Component ID: `evm` (HyperEVM execution, issue #3918, task RE-011).
- Target release and full SHA-256: node #115, `artifacts/node/115/hl-node`,
  105,896,032 bytes, `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
  Coordinates are ELF virtual addresses; window ends are exclusive.
- Source commit / reference commit: verified on origin/main
  `d0c7f02711601759ed75c3f90ad8613edb18efcb`. No upstream source was used; revm-like
  names come from the embedded panic path and are labels only.
- Claim status: **observation** for every address, instruction, relocation,
  table entry, Location record and literal below (re-derived by `verify.py`);
  **reconstruction compared with retained real-code rows** for the loaders,
  stores and handlers; **observation without a real-code comparison** for the
  cache database, the folding reads and the undo arms, which are implemented
  from their instructions and covered by owned unit and mutation tests;
  **inference** for role names (cache database, account state names, "spec >= 3").
- Scope included: both native SSTORE families from opcode table to database,
  cold and missing slots, skip, store failure, the database read behind a miss
  and the undo of the three journal tags the path writes. Excluded: SLOAD,
  physical hashbrown layout and growth, allocation failure, the state backend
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
python3 research/work-items/RE-011-node115-sstore-journaled-db/mutation_controls.py --check
cargo +1.95.0 test --offline --locked --manifest-path src/node115-sstore-journaled/Cargo.toml
cargo +1.95.0 test --offline --release --locked --manifest-path src/node115-sstore-journaled/Cargo.toml
cargo +1.95.0 clippy --offline --locked --all-targets --manifest-path src/node115-sstore-journaled/Cargo.toml -- -D warnings
cargo +1.95.0 fmt --manifest-path src/node115-sstore-journaled/Cargo.toml -- --check
sha256sum -c research/work-items/RE-011-node115-sstore-journaled-db/MANIFEST.sha256
```

`verify.py` (about 20 s) authenticates the digest, 11 windows (3,182 bytes, 733
rows) decoded from their FDE starts, 167 facts and 26 corruption controls, checks
the Rust `KECCAK_EMPTY` bytes against the binary, regenerates the four vector
files and rejects 3 retained-row corruptions. `--binary-only` skips the vectors.
`project_vectors.py` rewrites the vectors (`--check` compares). The node binary
is never executed and no captured instruction is emulated: the vectors come
from the pure model functions of `tools/re11_storage_warm115.py`,
`tools/re11_storage_cache_load115.py` and `tools/re11_sstore_gas115.py`, each
case bound to its retained row.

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

## Implementation and comparison

`src/node115-sstore-journaled` (MIT, edition 2024, no dependencies, Cargo.lock
from cargo 1.95.0) provides `load`, `store`, `execute_with`, `execute`, `CacheDb`,
`StateDb`, `state_storage`, `state_basic`, `revert_entry` and `revert_to` over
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
`0x36` 711, panics 207; composed 1,157 store runs. All 8 tests pass in debug and
release. `mutation_controls.py` applies 21 binary-derived rule changes (original
refresh, created-account zero, skip, tags 2/8/9, skip gate, failure status,
modern cutoff, cold surcharge, reserve, folding, cache bit 0 and insertion,
revert flag and order, address exemption); each fails at least one test
(`mutations.json`).

## Results and limitations

12,800/12,800 projected rows and 1,700/1,700 composed cases match; 167/167 facts;
26/26 binary and 3/3 row controls rejected; 21/21 mutations caught.

- The cache database, folding reads and undo arms have no real-code row
  comparison; their tests are owned. `Read` keeps only tags 0, 1 and 2. Family B
  vectors map raw tags above 2 with the inline predicates (nonzero account tag
  found, odd storage tag found), as its retained rows confirm, but `0x43c8f80`
  treats such account tags as absent, so `CacheDb` does not cover them.
- Composed cases join two validated models; the twin and call facts bind the
  boundary, but no single evaluation covers handler and store together.
- For the 207 panic rows the retained result confirms a panic with the same
  store call; the fault category comes from the model.
- The `+0x78` dword's meaning and the spec numbering are unknown.
- No component gate is requested.

Next question: the SLOAD handlers in slot `+0x54*8` of both tables, `0x2993ff0`
(A, calling loader slot `0x64e6d90` at `0x29942fe` and `0x2994364`) and
`0x2993bd0` (B), are both 1,042-byte FDEs; what are their gas and stack effects,
and do they reproduce the 1,700 retained family-A SLOAD rows through this crate?
