# RE-002 #3929 · REVM TSTORE in two #115 opcode tables

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Foundation, vendored-crates dependency. Base 5a8b05e93e.
Can the one fixed byte at +103 in the [Wave 2 comparison](../RE-002-i3929-harness-same-extent-wave2/)
be reproduced using the [context layout](../RE-002-revm-context-features/)?

## Evidence

ELF VA 0x2994e90..0x2994f1e is a complete .text FDE selected by both
0x6441210 and 0x6441f00 at opcode 0x5d. The other three tables select
0x4331640 or 0x4f04dd0. Only 0x2994e90 is compared here.
The [earlier semantic packet](../RE-011-transient-storage-115/) covers
the fork, static-call and stack guards. This packet compares the entire
handler from unmodified revm-interpreter 41.0.0.

Two builds agree on the complete 142-byte ThinLTO STT_FUNC, its one PLT32
relocation at +125 and CFI instructions after trailing zero padding.
No LSDA. 138 raw bytes agree, up from 137, and all 138 outside that field
agree. Flipping bit zero independently in each target byte rejects all
138 fixed-byte changes. The four field changes are invisible to that
comparison. The unmodified target call at +124 is checked separately
against 0x2972390. A one-byte shift fails.

The positive context reaches the journal with add rsi,0x270 at +100.
In the same four-unit build, a second TSTORE instantiation with the
same callee uses +0x2e8. Only byte +103 differs. In eight- and 32-unit
builds, the +0x270 variant has 46 fixed differences in the stack
transfers. The borrowed database and three configuration features are
sufficient in this probe. It uses the Wave 18 lock and does not request
Alloy rand. These observations neither identify the private type nor
determine a unique codegen-unit setting.

The referenced JournalInner::tstore measures 991 bytes against 2,192
in the target. No helper credit, CIE equivalence or gate change.
Next compare the writer's nested transient map lookup with the target's
0x295f490 read path. records.json retains the raw differences, controls,
CFI, table references and both writer hashes. The previous registry row
is retained under prior_candidate.

## Replay

Use fresh work directories at the repository root on Linux x86-64.
The [Wave 18 harness](../RE-002-node115-revm-alloy-wave18-census/harness/)
sets opt-level 3, overflow checks and ThinLTO. Its source and published
dependencies retain their licenses. Only the inspector's database is
changed to a mutable borrow. The verifier reuses the context packet's
unwind comparison. No captured or probe executable is run.

```sh
p=research/work-items/RE-002-revm-tstore-context
set -e
h=research/work-items/RE-002-node115-revm-alloy-wave18-census/harness
cp -r "$h" work/i9t18
sed -i 's/\.with_db(EmptyDBTyped::<std::convert::Infallible>::default())/.with_db(\&mut extra)/; /let mut evm_i =/i\        let mut extra = EmptyDBTyped::<std::convert::Infallible>::default();' work/i9t18/lib_revm/src/lib.rs
cargo +1.95.0 fetch --locked --manifest-path work/i9t18/Cargo.toml --target x86_64-unknown-linux-gnu
export CARGO_BUILD_JOBS=5 RUSTFLAGS="-C save-temps"
for build in a b; do
  units=4
  if [ "$build" = a ]; then units="4 8 32"; fi
  for c in $units; do
    cargo +1.95.0 build --locked --offline --release --target x86_64-unknown-linux-gnu --target-dir work/i9t18$build --manifest-path work/i9t18/Cargo.toml --workspace --config profile.release.package.hl_node115_revm_w18_lib.codegen-units=$c --features "revm/optional_balance_check,revm/optional_block_gas_limit,revm/optional_no_base_fee"
  done
done
rustc +1.95.0 -Vv
sha256sum work/i9t18/Cargo.lock work/i9t18/lib_revm/src/lib.rs
python3 "$p/check_store.py"
python3 "$p/register.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -m unittest tests.test_audit_i3929_harness_same_extent_wave2_115 tests.test_re11_transient_storage115
python3 tools/byte_window_overlaps.py
make verify catalogue-check
```

Initial generation used check_store.py --write, register.py --apply and
make catalogue. See offline.log for the focused comparison output.
