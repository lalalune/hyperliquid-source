# RE-010 #3925: do `IndexedAmounts` and the vaults amount entry points match #115 `0x44a9430` end to end on real bytes?

- Component ID: `vaults` (issue #3925). This validates the composed vault amount helper in
  `src/node115-vault-weight-update/amount.rs`: `IndexedAmounts::amount` and `amount_with_parameters`, with
  `AddressIndex::find`, `address_hash`, `AmountIndex::lookup`, `BaseFallback::convert_rows`, the held lookup and
  `ThirdAmounts::finish`. These landed in `888952e10`..`5318d2170`. It also validates the vaults entry points in
  `src/vaults/src/amount.rs`. `packed_amount_reporting` and `packed_amount` are adapters over `IndexedAmounts`.
  `vault_amount_with_third` keeps its own mode-1 conversion (`base_entry_amount`, `accumulate_rows`) and held
  search (`held_amount`).
- Target release and full SHA-256: Linux x86-64 node #115, `artifacts/node/115/hl-node`,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Source commit / reference commit: `faa693ceea24fe31fc449cb54c1f9d5a3767329f` (origin/main). `6ed2cd6ac` (04:00) refactored `convert_rows`
  into `fold_rows` and added mode-4 `source_rows`; the mode-1 path tested here was re-run after it. No reference
  source.
- Claim status: **observation**. Expected outcomes come from interpreting #115 bytes and are compared with the
  unchanged Rust model. Store and table contents are controlled memory images built by the harness, not captured
  node state.
- Scope included: 23 FDE extents run from bytes. These are the helper `0x44a9430`, both address-map lookups
  `0x4716be0`/`0x4716cc0`, their hasher `0x4717440` (SipHash-1-3 via `0x45927a0`), both group probes
  `0x3ee6740`/`0x3ee69c0`, the mode-1 base loop `0x3beb980` with B-tree iterator `0x37c5ba0` and row callee
  `0x448b800`, the held search `0x45584b0`, the third lookup `0x369a210` (`0x4555250`), the extra term
  `0x3694920` (`0x4556410`, `0x455b7b0`, `0x63efec0`), and the three lazy closures `0x44db370`, `0x3c4c590`,
  `0x36ccbc0` with their constructors `0x44e9f40`, `0x3d25c00`, `0x3714110`. There are no hooks for base
  conversion or the address probes.
- Hooked services: `memcmp` (GLOB_DAT import), and the `Once` driver `0x5c87d50`. The driver's arguments are
  checked and it runs the real closure in nested execution. Also hooked: the overflow reporter `0x4524e40` (call
  site and location recorded), and the panic and bounds services `0x1680cbf`, `0x1680c10`, `0x1681da0`,
  `0x5c9d1a0` (role, index, length and partial loop words recorded, then stop). A division by zero at
  `0x448b85a`/`0x448b884` is the interpreter's `#DE` halt.
- Excluded: callers of the helper, unwinding, concurrency on the lazy `Once`, and allocator effects (none occur
  on these paths; the heap is checked unchanged after every case).

## Reproduce

```sh
python3 research/work-items/RE-010-node115-vault-indexed-amount-e2e/verify.py   # ~8 s; reproduces both outputs
RUSTUP_TOOLCHAIN=1.95.0 cargo test --offline --locked --manifest-path src/node115-vault-weight-update/Cargo.toml
RUSTUP_TOOLCHAIN=1.95.0 cargo test --offline --locked --release --manifest-path src/node115-vault-weight-update/Cargo.toml
RUSTUP_TOOLCHAIN=1.95.0 cargo test --offline --locked --manifest-path src/vaults/Cargo.toml --test indexed_amount_vectors_115
bash research/work-items/RE-010-node115-vault-indexed-amount-e2e/rust_controls.sh     # output: rust-controls.log
bash research/work-items/RE-010-node115-vault-indexed-amount-e2e/vaults_controls.sh   # output: vaults-controls.log
(cd research/work-items/RE-010-node115-vault-indexed-amount-e2e && sha256sum -c MANIFEST.sha256)
```

Python 3.12.3, standard library plus `tools/x86_115.py`; rustc/cargo 1.95.0, no dependencies. `verify.py`
checks the digest, the 23 FDE extents, 11 slot relocations, the three lazy statics (state 3 in the file,
constructor relocations, closure vtables) and 23 raw-byte witnesses. It then runs 700 seeded cases and 250
byte-patched reruns. Without `--write` it must reproduce `records.json` and
`src/node115-vault-weight-update/tests/indexed_amount_vectors.tsv` byte for byte. That file is 1,055,650 bytes,
SHA-256 `f0caac93035ac25db671e07235c354c759f9c1d750f2a2969a711ee5a8c85a31`. The target is never executed.

## Evidence

- Each case builds both address maps as hashbrown tables. Control bytes come with the 16-byte mirror. Rows are
  `0x98`/`0x70` bytes with the key at `+0x80`/`+0x58`, and SipHash seeds sit at `+0x38`/`+0x40`. Every query
  hash is computed by the real `0x4717440` bytes and cross-checked against an independent SipHash-1-3.
- Table modes: plain; decoys (same tag, near key); `deep` (no EMPTY in the first group); `deeper` (target in the
  third triangular group `[h+48,h+64)` with an EMPTY in `[h+32,h+48)`); `bounds` (a same-tag bucket past `len`
  before the target); `late` (after it). Tables have 16, 32 or 64 buckets.
- Stores (base cells, held balances, users, tokens and factors) are built either as rings or as real B-tree nodes
  (height 0-2, parent links). Each lazy default is either pristine (state 3) or forced beforehand through its
  real closure. All 8 combinations occur.
- Outcomes: 527 returns, 43 `map1` and 29 `map2` bounds failures, 45 loop bounds stops (with the four partial
  words), 43 invalid products, 13 zero divisors. 124 cases report base diagnostics (58 distinct `O`/`S`/`U` sequences). Settlement
  reports: `T` ×57, `U` ×15, `UT` ×3.
- At `0x44a94a3` the harness reads the four words the loop stored in the helper's `[rsp+0x20]` buffer
  (`0x3bebd0d`..`0x3bebd1d`: total, reserve, magnitude, adjusted). The helper reads only word 0 and overwrites the
  buffer with a key copy at `0x44a94c0`, so the other three are dead in this caller. They are still the loop's
  outputs and appear in every `ret` line. Of the 527 returns, 255 have a nonzero reserve, 267 a nonzero magnitude,
  and 233 have adjusted different from total.
- Byte patches of the real code, each changing results in at least one rerun: modulus `10001` (135 of 250 reruns
  differ), parameter word 3 (112), start `+0x50` (142), probe stride 32 (38), seed swap (150), single-row tail
  offset (36), held word 2 (49), tag dword 2 (59).
- Coverage of the run bodies is in `records.json`. Every unreached instruction in the helper, the loop, the
  probes and the map lookups was attributed:
  - padding `nop`s (`0x44a955c`, `0x44a963c`, `0x3beba8e`, `0x3bebaf3`, `0x3bebbc9`, `0x3ee6809`);
  - the tag-skip branch `0x3bebb18`/`0x3beba90`, dead because `0x44a9430` passes `edx = 1`;
  - the ring null-entry exit `0x3bebaee`;
  - the probes' checked stride/position overflow panics (`0x3ee681c` → `0x647a940`, `0x3ee6829` → `0x647a958`,
    `0x3ee6852` → `0x647a970`, and the same in `0x3ee69c0`);
  - the callers' bounds re-check `0x4716ca3`/`0x4716d7a` (location `0x6493b30`), which cannot fail after the
    probe's own check.

  The callee `0x448b800` reaches 75/102. The remainder are modes 0/2/3/4, dead from this caller (`ecx = 1`).

## Implementation and comparison

`src/node115-vault-weight-update/tests/indexed_amount_vectors.rs` (new; MIT) parses the vectors. It builds
`IndexedAmounts` from the landed public types and compares the value, the stop (`BaseStop` with partial totals),
the table panic (index and length), the ordered conversion and settlement reports, and the readiness of all three
`OnceLock` defaults after the call:

- `amount` (closure calls `convert_rows`) runs twice, with every store form as recorded and then swapped
  between ring and tree. Its `convert_rows` totals must equal the four loop words. For an empty store the closure
  is skipped, and the native words must be `(start, 0, 0, start)`;
- `amount_with_parameters` runs once, and its interleaved `IndexedOverflow` order is checked.

Result: 2/2 tests pass in debug and release (counts 527/72/101 pinned). The crate's other tests (17 unit, 2 extra-term) still pass.
No divergence was found, so the model is unchanged.

`rust_controls.sh` edits temporary copies of `amount.rs` at every occurrence of one pattern, builds them, and
runs both tests. All 17 mutants are detected, and the unmodified copy passes (`rust-controls.log`):

- hash length 19
- linear probe
- DELETED ends the probe
- 16-byte key compare
- unchecked single row
- default forced only on a miss
- empty start 0, which only `amount` uses
- conversion start 0
- modulus 1000
- parameter word 3
- tag low bit
- divisor low 16 bits
- unclamped reserve
- adjusted reported unsigned
- held ignored
- held looked up before conversion
- divide by 128

`src/vaults/tests/indexed_amount_vectors_115.rs` (new; MIT) reads the same vector file:

- `packed_amount_reporting` runs on all 700 cases. It compares the value, the settlement reports, the ordered
  conversion reports, the loop words, the stop with its partial words, the table failure and the readiness of the
  three defaults.
- `packed_amount` runs on the 628 cases without a table failure. Its stop must map to `ConversionStop`, with
  `len` equal to the parameter count.
- `vault_amount_with_third` runs on the same 628 cases, which pass both address selections. The test selects the
  row whose key equals the query; otherwise it uses the defaults (start 0, no rows, empty held store). It compares
  the value, the settlement reports, the signed and unsigned overflow counts, the loop words, the mapped stop and
  the third default's readiness.

Result: 2/2 pass in debug and release.

`vaults_controls.sh` applies the same scheme to `src/vaults/src/amount.rs`, with sibling crates symlinked. All
10 mutants are detected and the unmodified copy passes (`vaults-controls.log`):

- sign limit `2^62`
- tag low bit
- divisor low 16 bits
- unclamped second
- modulus 1000
- tagged rows skipped
- row-offset overflow uncounted
- held ring word 2
- held tree word 1
- bounds length 0

Divisor low 16 survived until the loop words were recorded: the quotient feeds only the reserve word.

The first draft of the vectors missed the linear-probe and modulus-1000 mutants, so the `deeper` mode and
bounds keys with `key % 10000 >= 1000` were added.

## Results and limitations

- Agreement: 700/700 cases for `amount` (× 2 store forms), 700/700 for `amount_with_parameters`, 700/700 for
  `packed_amount_reporting`, and 628/628 for `packed_amount` and for `vault_amount_with_third`. The
  confirmed behaviours are:
  - the lazy defaults are forced even when the lookup hits;
  - a conversion stop leaves the held and third defaults untouched;
  - the single-row table path compares the key without hashing;
  - a bounds stop keeps the four partial loop words.
- Not covered:
  - Mode 4: `source_rows` (`6ed2cd6ac`, caller `0x446be39`, `edx = 0`).
  - The tag-skip flag. This caller passes `edx = 1`, `ecx = 1`.
  - Probe exhaustion: every table keeps an EMPTY byte. The model panics there; the native code would keep
    probing.
  - Tables larger than 64 buckets.
  - B-trees taller than 2.
  - 38 instructions of the iterator `0x37c5ba0` that have not been attributed.
  - The dead `Err(2)` branch of `0x3694920` and the 128-bit-divisor path of `0x63efec0` (see
    `RE-010-node115-vault-extra-term-vectors`).
- No progress gate is requested.
