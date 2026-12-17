# RE-011: Execute the transient-storage arm (tag 10) of the node #115 journal undo dispatcher 0x5be3400

- Component ID: `evm` (HyperEVM execution, issue #3918, task RE-011).
- Target release and full SHA-256: node #115, `artifacts/node/115/hl-node`,
  105,896,032 bytes, `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
  Coordinates are ELF virtual addresses; window ends are exclusive.
- Source commit / reference commit: origin/main
  `15821c9e12d1ce4acc4d766641ecc359b87928ee`. The only public source used is
  the vendored foldhash 0.2.0 `src/seed.rs`
  (`src/node115-transient-rollback-branches/physical/vendor/foldhash-0.2.0`),
  as the reference formula for the seed check.
- Claim status: **observation** for the caller context below (static
  disassembly of the authenticated ELF). **Reconstruction compared with
  executed #115 code** (interpreted by `tools/x86_115.py`, two table reserves
  stubbed) for tag 10. The model under test is the maintainer's
  `src/node115-transient-rollback-branches/lib.rs` (SHA-256
  `1fef22562ec717ded86da64447ee35342757686150f0ef7b66831b97c104441a`):
  `Journal::decode`, `restore` and `erase_controls`, which were written from a
  static reading of the code. This packet does not edit them.
- Scope included: the dispatch of `0x5be3400` through jump table `0x942248`,
  the tag-10 arm `0x5be372b` and the helpers it reaches, which are `0x5be3340`,
  `0x5be2460`, `0x5be2d40`, `0x5be1140`, `0x5be1e70` and `0x5be1fd0`. Also
  included is the transient context passed by the revert loop `0x29710e0`.
  Excluded: the reserve bodies `0x5be16e0` and `0x5be12a0`, which are stubbed,
  the seed-block initializer `0x1770b40`, the other dispatcher arms (owned by
  `RE-011-node115-undo-account-arms` and `RE-011-node115-sstore-journaled-db`),
  and the code that writes tag-10 records.

## Prior work and what is new

The `RE-011-node115-transient-rollback-branches` sub-packets read this arm
and its helpers statically and compared independently compiled Rust objects.
These are `record-restore-i3918`, `zero-caller-i3918`, `slot-erase-i3918`,
`tls-seed-i3918`, `address-reserve-i3918` and others. None of them executes
the #115 instructions. `RE-011-node115-undo-account-arms` executed tags
0, 1, 3, 4, 5, 6, 7 and 11 and excluded tag 10. `RE-011-node115-sstore-journaled-db`
executed tags 2, 8 and 9. This packet adds three things:

- Tag 10 is executed on 2,400 cases, covering the real dispatch, the arm and
  six helpers.
- The vectors are replayed through the maintainer's model.
- The context the revert loop passes is located.

## Which transient context the revert loop passes

- `0x296e2b0` (FDE `0x296e2b0..0x297013f`) sets `r12 = r14 + 0x270` at
  `0x296e52f`. It then calls the revert loop `0x29710e0` with `rdi = r12` at
  `0x296eb7e` and at `0x296f08f`.
- `0x29710e0` (FDE `0x29710e0..0x29712bc`) sets `r14 = rdi + 0xc8` at
  `0x2971147` and `r15 = rdi + 0xf0` at `0x297114e`. It loads
  `rbx = [GOT 0x64e6d68]` (RELATIVE to `0x5be3400`) at `0x2971195`.
- The loop then walks the entries from newest to oldest. A tag of 12 stops the
  walk (`0x29711a5`). For each other entry, `cl` is set when the byte at
  `[rdi + 0x126]` is 3 or more, and the 0x58-byte entry is copied to
  `rsp + 0x30`. The `call rbx` at `0x29711f7` then passes `rdi` = the copy,
  `rsi` = state + 0xc8 and `rdx` = state + 0xf0.
- So the context of the tag-10 arm is host + 0x270 + 0xf0 = **host + 0x360**.
  TLOAD `0x2994410` reads the same map (`add rsi, 0x360` at `0x299444d`).
- This caller never passes a null context. The null no-op at `0x5be3772` is
  still executed here because the dispatcher accepts a null context.

## Execution

`emulate.py` uses the `Env` of `RE-011-node115-sstore-journaled-db/emulate.py`,
which supplies the synthetic `.bss` seed `0x64ffe90` and the per-thread
foldhash state at `fs - 0x578`.

Memory holds nested hashbrown images:

- Outer buckets are 0x40 bytes: address (20), padding (4), the inner RawTable
  header (32) and the inner seed (8).
- Inner buckets are 0x40 bytes: key (32) and value (32).

The tables are built with the binary's folded-multiply hashes and come in five
shapes: empty singleton, roomy, full, tombstoned and dense. Dense tables use
32 or 64 buckets and include adversarial insertion orders whose probes need a
second group, and near-miss keys and addresses that share an h2 byte.

Inputs:

- `rsi` (the account map) is the unmapped pointer `0x7e0000e00`. Any
  account access would halt the run, and none occurs.
- `rcx` is 0 or 1, the domain of the caller's `setae`.

The reserves behind GOT `0x64e6d78` (outer) and `0x64ec280` (inner) are
stubbed with argument checks. They rehash into a fresh table and are reached
only when `growth_left` is 0.

The shared decoder is not edited. Five instructions are handled in this packet:

| Instruction | Address | How it is handled | Executions |
|---|---|---|---:|
| `mov rax, fs:[0]` | `0x5be3809` | reads a cell holding the synthetic thread pointer | 468 |
| `shld rax, r10, cl` | `0x5be2d78` | decoded through its `shrd` twin, run by the shared shld rule | 670 |
| `movmskps eax, xmm1` | `0x5be3792` | packs the four dword sign bits | 2,275 |
| `psubq xmm1, xmm0` | `0x5be218d` | subtracts each qword lane modulo 2^64 | 687 |
| `bsr r9w, dx` | `0x5be1232` | a zero source (10 times) keeps the 0x1f preset; a nonzero source (420) runs the shared rule | 430 |

The generator checks every case and rejects the run if any check fails:

- Heap writes stay inside the transient table images, the context header and
  the thread hash word.
- The record is unchanged.
- Every table decodes cleanly: h2 control bytes, mirror bytes, items and
  `growth_left` accounting.
- The seed is derived at most once, and only when an address is inserted.
- The thread state changes only when a seed is derived.

## Results

The run covers 2,400 cases from RNG seed `0x5be372b`, which is
495,526 interpreted instructions. The vectors are in
`crosscheck/tests/emulated-undo-transient.txt` (21,758 lines, SHA-256
`dd1b295d873045817aabf57dc6a9ca56d701e04c387026d5e74ee2c18a325bea`).

| Outcome | Cases |
|---|---:|
| null context: no change | 125 |
| zero old value, address absent: no change | 495 |
| zero old value, key absent: no change | 240 |
| zero old value, erase writes EMPTY `0xff` | 397 |
| zero old value, erase writes DELETED `0x80` | 33 |
| nonzero old value, key exists: value restored | 423 |
| nonzero old value, new key in an existing map | 219 |
| nonzero old value, new address: seeded inner map | 468 |

Reserves happen 542 times for inner tables and 73 times for outer tables.
`0x5be1fd0` reserves whenever `growth_left` is 0, before it probes
(`0x5be2010`). As a result, a full table reserves even when the key already
exists. Every new address starts from the empty template at `0x64bf8c8`, whose
RELATIVE entry points to `0x450150`, so it always reserves.

The crosscheck crate `crosscheck/` (path dependency only) replays every case.
Both of its tests pass:

- `restore` gives the executed maps for all 2,400 cases.
- `erase_controls` gives the executed control bytes, mirror, `growth_left` and
  `items` for all 430 erase rows. By mask, the rows are 3: 165, 7: 140,
  15: 21, 31: 71 and 63: 33.
- All 468 new-address seeds match foldhash 0.2.0's `RandomState::default`
  (std thread-local branch) with the stack address `rbx = rsp` from
  `0x5be37b7`. The formula is `state' = fold(stack, ARBITRARY1 ^ state)` and
  `seed = fold(state', ARBITRARY2)`. The binary stores the seed at bucket end
  minus 8.
- All 255 other tags decode to `None`.

Coverage of the arm:

- `0x5be372b..0x5be3915`: 101/101.
- `0x5be39e4..0x5be3a33`: 22/22.
- Tail `0x5be3ae9..0x5be3b49`: 13/23. Three parts are not executed:
  - the third probe-group jump at `0x5be3b0c`;
  - the seed-block initializer call `0x5be3b0e..0x5be3b20` (GOT `0x64e22e8`,
    `0x1770b40`), because the block is set to the initialized state 2;
  - the unwind pad `0x5be3b3a..0x5be3b44`.

Coverage of the helpers:

| Helper | Executed | Not executed |
|---|---|---|
| `0x5be1140` | 92/92 | none |
| `0x5be1e70` | 95/95 | none |
| `0x5be2460` | 67/67 | none |
| `0x5be3340` | 53/54 | `0x5be33bc` |
| `0x5be1fd0` | 147/154 | `0x5be20e9..0x5be20ef` (a full group holding DELETED) and `0x5be2214..0x5be2226` (the small-table wrap fix-up) |
| `0x5be2d40` | 37/63 | entries with a non-empty buffer, which a 32-byte key never reaches |

## Code-byte controls

`emulate.py --check` applies five in-place patches. The generator records each
one (none is rejected by its checks), each changes the vectors, and each fails
`tag10_undo_matches_executed_0x5be3400` of the unchanged crate.

| Patch | Effect |
|---|---|
| `0x5be3795` `83f00f` → `83f007` | the zero test requires dword lane 3 to be nonzero |
| `0x5be2505` `660f74eb` → `660f74ed` | the outer lookup ignores address bytes 16..20 |
| `0x5be124c` `664183f80f` → `664183f81f` | the erase writes EMPTY up to span 31 |
| `0x5be37a6` `f30f6f4f10` → `f30f6f4f08` | the high half of the restored value comes from old + 8 |
| `0x5be3836` `…09a4` → `…09a5` | changes the top byte of the ARBITRARY2 multiplier |

## Reproduce

Run these from the repository root, with the #115 ELF available to
`tools/x86_115.py` and Rust 1.95.0:

```sh
d=research/work-items/RE-011-node115-undo-transient-arm
python3 $d/emulate.py --check   # regenerate, compare, then run the crate on the committed and 5 control vectors (~35 s)
cargo +1.95.0 test --offline --locked --release --manifest-path $d/crosscheck/Cargo.toml
cargo +1.95.0 clippy --offline --locked --all-targets --manifest-path $d/crosscheck/Cargo.toml -- -D warnings
sha256sum -c $d/MANIFEST.sha256
```

## Limits and next step

- The reserves are stubbed, so the physical slot chosen after a reserve is
  the stub's choice. The static `address-growth-i3918` and
  `inner-rehash-i3918` packets cover the reserves.
- The inner-insert metadata (h2 byte, and the growth decrement for EMPTY
  versus DELETED) is checked only by the generator's table validation. The
  crate does not check it.
- Memory is synthetic, and the seed's stack address comes from the
  interpreter's stack.
- This packet does not establish whether any other caller passes a null
  context.
- There is no byte-window, registration or progress-gate claim.
- Next step: execute `0x5be16e0` and `0x5be12a0` with their rehash callbacks
  instead of stubs, and reach `0x5be20e9` and `0x5be2214` with targeted images.
