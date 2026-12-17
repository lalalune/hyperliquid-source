# RE-010 · `#3912` Wave 7: Action `Clone` / `Debug` / `PartialEq` / `Drop` Traits

Issue `#3912`, component `action-wire`. Target: Linux x86-64 `artifacts/node/115/hl-node` #115,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Static analysis only;
the captured node binary was never executed.

## Result

Deriving `Clone`, `Debug`, and `PartialEq` across the `Action` payload types (offline `rustc +1.95.0`
ThinLTO, `0` `crates.io` registry entries) recovers **61 previously unregistered Rule-H-strict
`#115` `.eh_frame` FDEs (16,417 B, `0` non-relocation byte diffs, `0` extent mismatches)**, including
previously unmatched `Clone` implementations in `0x5b5xxxx..0x5b6xxxx`:

- First-party `action-wire`: **25 FDEs / 7,625 B**
- Attributed library/sysroot (`rust-core` / `rust-alloc` / `rust-std` / `vendored-crates`, neutral `foundation`): **36 FDEs / 8,792 B**

## Replay

```sh
python3 research/work-items/RE-010-i3912-action-traits-clone-debug/rebuild.py --self-test
python3 -m unittest tests.test_action_wire_i3912_traits_clone_debug_115
```

## #3929 replay repair (Linux x86-64)

On base `ca525dd2bdd1548890075e17cafe9bb93f36adc2`, the exact scoped command
`python3 -B -m unittest discover -s tests -p test_action_wire_i3912_traits_clone_debug_115.py -v`
failed its manifest test with `FileNotFoundError` for
`harness/action_traits_crate/target/.rustc_info.json`; the target replay test passed.
The test, packet and shard at this base are identical to reported failing revision
`7b56eb223` (`git diff 7b56eb223 ca525dd2b --` over those three scoped paths is empty).

The original manifest (SHA-256
`6fb1526649192dc1a8db92327c94e5897e0c4edbb8a8db208e295d2305cfa124`)
contained 2,650 rows below `harness/action_traits_crate/target/`. None of those
files was committed or present; `.gitignore:9` excludes `target/`. These were
local Cargo build-cache hashes, not missing locked source dependencies. The
remaining 21 rows all resolved and matched their original hashes. The shared
verifier grandfathered the absent rows, explaining why `make verify` passed
while this packet's stricter test failed.

Remove only the 2,650 cache rows and retain every durable evidence/source/lock
entry. Their historical hashes remain in the original manifest at the base
revision above. Add a test assertion rejecting `target` path components, even
when such a file exists and has the expected hash. The README hash changes only
for this repair note. Original bodies, records, offline results, locks, registry,
replay verifier and acceptance thresholds remain unchanged.

Validation on the same authenticated #115 target:

- Scoped unittest discovery: **2/2 pass**, versus **1 error / 1 pass** before.
- `python3 -B research/work-items/RE-010-i3912-action-traits-clone-debug/rebuild.py --self-test`:
  **61 FDEs / 16,417 B**, raw **14,997 B**, first-party **25 / 7,625 B**, library
  **36 / 8,792 B**, withheld **6 / 1,748 B**, controls **5/5**. All four original
  corruption branches are exercised; nine records qualify for the callee-size
  corruption. The fifth control checks the zero-registry lock.
- Temporary packet copies rejected a changed `records.json`, a missing
  `records.json`, and an added hash-correct Cargo-cache manifest entry.
- `make doctor`: analysis ready; exact rebuild readiness remains false.
  `make index fde-index` generated previously absent static indexes for the
  same target digest. These indexes do not establish function ownership.

This repairs packet portability only. It does not claim a new source rebuild,
new windows, whole-node equivalence, or progress-gate completion. Full-suite and
catalogue integration remain with the coordinator; no captured code was run.
