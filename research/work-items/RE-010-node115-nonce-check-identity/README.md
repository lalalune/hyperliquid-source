# RE-010 #3914: byte identity of the node #115 nonce admission check `0x4228080`

Component `l1-shared` (issue #3914, gate `identity`). Target: Linux x86-64 node #115 `artifacts/node/115/hl-node`,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. The binary is never executed.

## Result

`probe/src/main.rs`, built by `cargo +1.95.0 build --offline --locked --release` with the profile in
`probe/Cargo.toml` (thin LTO, 16 codegen units, overflow checks on) against the repository copy of chrono 0.4.38
(`src/node115-base/vendor/chrono-0.4.38`), reproduces three complete FDEs. Two builds are byte-identical.
`body.bin` holds the three probe bodies with their six masked call fields zeroed (see "Probe link layout").

| Window id | Target FDE | Bytes | Equal outside masks | Masks |
| --- | --- | --- | --- | --- |
| `node115-i3914-l1-shared-nonce-check-4228080` | `0x4228080..0x4228309` nonce admission check | 649 | 641/641 | 2 PLT32 (`0x4551530`, `0x450c430`) |
| `node115-i3914-l1-shared-nonce-ring-search-4551530` | `0x4551530..0x4551640` `VecDeque<u64>::binary_search_by` (`rust-alloc`) | 272 | 272/272, raw equal | none |
| `node115-i3914-l1-shared-nonce-evict-fold-450c430` | `0x450c430..0x450c75c` `vec_deque::Iter<u64>::try_fold` with the eviction closure (`rust-alloc`) | 812 | 796/796 | 4 PLT32 (`0x35bd8a0` twice, `0x4555f40` twice) |

Total 1,733 bytes. Every call destination is checked on both sides. In the target, `verify.py` decodes each call and
requires the recorded destination. In the probe build, each masked call must reach a function whose symbol has the
same kind (`binary_search_by`, `try_fold`, `search_tree`) and whose symbol size equals the target destination's FDE
size: 272 (`0x4551530`), 812 (`0x450c430`), 146 (`0x35bd8a0`) and 284 (`0x4555f40`). All five probe functions
must be distinct. Each relocation row records this size as `callee_size`. The two fold callees `0x35bd8a0` and
`0x4555f40` are already registered by other packets (`node115-rust-vendor-w8-rust-alloc-35bd8a0`,
`node115-foundation-map-search-4555f40`). They are not registered again here, but `verify.py` requires the probe
callee bodies to equal their 146 B and 284 B target bodies byte for byte. Both are leaf functions with no
PC-relative field, in either link layout.

Correction after review of 40621471e8: the symbol name alone could not tell the two `binary_search_by` callees apart.
Both names read `..VecDeque$LT$T$C$A$GT$16binary_search_byE` once the hash is stripped, so a resolver that sent
the fold's calls to the 272 B `u64` search still passed with unchanged `records.json` and `body.bin`. The size, byte
and distinctness checks above reject that substitution ("callee size").

## Probe link layout (correction after review of d1eb4132aa)

- The linked probe has two layouts, and the clone path chooses one. Cargo hashes the absolute path of the chrono path
  dependency (outside the probe workspace) into `-C metadata`. The resulting symbol hashes decide the order of the
  probe's two `VecDeque::binary_search_by` monomorphs. One is the 272 B `u64` ring search (#115 `0x4551530`, FDE
  272 B). The other is the 284 B search over 24-byte entries (the kind of #115 `0x4555f40`, FDE 284 B in a 288 B
  slot). Layout A puts the 272 B search at probe `0x1ad10` and the 284 B one at `0x1ae20`. Layout B puts the 284 B
  one at `0x1ad10` and the 272 B one at `0x1ae30`. The check (`0x1b1f0`) and the fold (`0x1b9f0`) stay in place.
- Only the masked call fields differ. Check+0x194 reads -1656 in A and -1368 in B (+288). Fold+0xdf and +0x224 read
  -3251/-3576 in A and -3523/-3848 in B (-272). Check+0x247 (1461) and fold+0x7b/+0x1bc (-2719/-3040) are the same
  in both. All other bytes are identical.
- d1eb4132aa stored the linked bodies of layout A. `verify.py` then failed with "drift in records.json" from every
  layout-B path. In one clone that was 4 of 7 alternate roots. The layout-B source digests were check `1762e148...`
  and fold `af47ada3...`; layout A gave check `ea2c0206...` and fold `04f3a9d7...`.
- `verify.py` now zeroes the recorded call fields before comparing and recording, as they are in a relocatable
  object before linking. `compare` masks those fields, so the comparisons outside them are unchanged (641/641,
  272/272 raw equal, 796/796). Each stored body is now the target body with its masked fields zeroed, so it no
  longer depends on the layout. New source digests: check `99c26820...`, fold `87bfc070...`; search is unchanged
  (`a198e0eb...`). The run prints the linked displacements as `link_layout` before the result line.

## Observations

- The body, both call destinations and the FDE extent, read from the target by `verify.py`.
- The record written through the first argument: a 16-bit tag at offset 0 (`0xcb` ring floor or lower bound,
  `0xcc` upper bound, `0xcd` duplicate, `0x61` pending eviction, `0x1a2` success) and two 64-bit words at 8 and 16.
- On success the stored words are `1` and the `Err(pos)` insertion index returned by the search call (register `rdx`
  after the call), not the upper bound. The wrapper `0x4228310` tests the first word for `1` and passes the second
  to the ring insertion.
- No `rax` return of the record pointer: the function is internal after LTO. A plain `rustc --emit=obj` build keeps the
  SysV `sret` return in `rax` and differs; the thin-LTO bin build reproduces the target.

## Inferences (each one was needed for byte equality; alternatives tried are listed)

- Rust return type `Result<Option<usize>, E>` with `E` a 418-variant enum that has a 16-bit tag (the `Ok` niche is
  418 = `0x1a2`). `E` must contain at least one variant with a field of alignment below 8; otherwise rustc widens the
  tag to 64 bits and every tag store becomes a QWORD store. The probe uses `V0(u8)`; the real field is unknown.
- The context is passed by value (32 bytes, so by pointer in the ABI) and destructured in the order
  `flag_a, nonce, pending, flag_b` before use; the order `nonce, pending, flag_a, ..` moves one `cmp` instruction.
- The two time margins come from one tuple selected by `flag_b`
  (`(86_280_000, 172_680_000)` or `(86_400_000, 172_800_000)`); two separate `if flag_b` selects are jump-threaded
  by LLVM into a different layout, and a shared 120,000 ms margin adds an overflow check.
- The clock is a chrono `NaiveDateTime` read through `and_utc().timestamp_millis()`, clamped with `max(0)`. A hand
  copy of the chrono arithmetic, or chrono with overflow checks off, reorders the calendar arithmetic.
- The duplicate test is `match ring.binary_search(&nonce) { Ok(_) => Err(0xcd), Err(pos) => pos }`.
- The eviction fold is `ring.iter().take(len.saturating_add(1).saturating_sub(limit)).any(|&x| pending.contains(&x))`;
  the by-value pattern is needed: the target copies each nonce to the stack before both lookups.

## Unknowns

- Real names of the types, fields and the error enum, and the field that keeps its tag 16 bits wide.
- The pending container is reconstructed only as far as the bytes demand: an enum niche-packed into the `VecDeque`
  capacity word, `VecDeque` of 24-byte entries keyed by their first `u64`, or `BTreeMap<u64, V>` with a 12-byte,
  4-aligned `V` (node `len` at `0xe6`, edges at `0xe8`). The probe uses `[u32; 3]` for `V` and two `u64` tail fields for
  the entry; the real types are unknown.
- Whether the original crate used exactly this cargo profile. The probe shows that this profile is sufficient, not
  that it is the original one.

## Reproduce

```
python3 research/work-items/RE-010-node115-nonce-check-identity/verify.py
```

It checks the target digest, the three FDEs and every target call destination, builds the probe twice offline,
resolves the probe callees through the probe call graph (kind, target FDE size, distinctness, and leaf bytes for
`0x35bd8a0` and `0x4555f40`), compares each window with `tools/byte_progress.compare`
and rejects single-byte instruction mutations and every dropped mask. `--write` regenerates `records.json` and `body.bin`; without it the run fails on drift.
`offline.log` is the output of one run (layout A). `tests/test_l1_shared_nonce_check_identity_115.py` also replays the
packet from two fixed roots, `/tmp/hl-node115-i3914-nonce-layout/a` and `.../b`. With cargo +1.95.0 these link
layouts A and B, and the test requires both layouts and the same result from each.
