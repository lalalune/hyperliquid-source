# RE-002 #3929 · TLOAD and its transient map lookup in one object

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Foundation, vendored-crates. Can one published-crate build explain both
the caller's field offset and the lookup's hash implementation?

## Comparison

Two clean Wave 7 builds with rustc 1.95.0, ThinLTO, overflow checks,
one root CGU, REVM 41.0.0 and Alloy primitives 1.6.1 agree. The probe
uses both a borrowed and an owned EmptyDB. The borrowed path gives the
following full STT_FUNC and .text FDE comparisons. The only registration
is the first row, replacing the [Wave 2](../RE-002-i3929-harness-same-extent-wave2/)
REVM 40.0.3 candidate in place and preserving its seven fixed differences.

| #115 interval, exclusive end | Role | Raw | Outside relocations | Field |
|---|---|---:|---:|---|
| 0x2994410..0x299448e | host::tload | 122/126 | 122/122 | PLT32 +77 |
| 0x295f490..0x295f683 | TransientStorage::get_value | 495/499 | 495/495 | GOTPCREL +24 |
| 0x2994e90..0x2994f1e | host::tstore | 138/142 | 138/138 | PLT32 +125 |

All three fields are four bytes with addend -4. For each row, one bit
flipped independently in every fixed byte fails. Only field changes
survive. A one-byte shift fails. The FDE instructions match after
trailing zero padding and none of the three FDEs has an LSDA. CIE and
final link equivalence remain open.

Slot 0x5c in both tables at 0x6441210 and 0x6441f00 selects 0x2994410.
Other tables select 0x43310d0 and 0x4f04370, which receive no credit.
The call at 0x299445c reaches 0x295f490. Its object relocation names the
lookup section in that same object, and the section exactly equals the
[existing Wave 4 body](../RE-002-i3929-dep-coverage-wave4/). The object
references foldhash 0.2.0 GLOBAL_SEED_STORAGE. The target RIP displacement
reaches GOT 0x64dfa78 whose R_X86_64_RELATIVE points to 0x64ffe90
in .bss. No runtime seed value is inferred. See also the
[static lookup analysis](../RE-011-transient-storage-115/).

## Controls and limits

The owned EmptyDB variant uses +0x380 instead of +0x360 and differs at
+64. With the Wave 18 lock and Alloy primitives 1.5.2, switching only
Alloy rand on moves the borrowed map from +0x348 to +0x360 and removes
the last fixed difference. Neither 1.5.2 lookup matches the target extent
(505 and 504 bytes respectively). Its fixed-key map uses Fx hashing.
Alloy primitives 1.6.1 uses foldhash for those keys. The Wave 7 result
supports that hashing implementation, without establishing a unique
version or graph. The two harnesses also differ in other dependencies.

The same Wave 7 object independently matches the
[TSTORE handler](../RE-002-revm-tstore-context/). Its call reaches
0x2972390 in the target. The compiled JournalInner::tstore spans 2,200
bytes and the target FDE spans 2,192. This rules out this writer as an
exact match. Neither the writer nor any second copy of the two existing
matches is registered. Helper inlining and private build flags remain open.

## Replay

Run from the root with fresh work/tload. The two existing locked
harnesses retain their licenses. build.sh modifies only probe callers in
ignored copies. No executable is run for comparison.

```sh
set -e
p=research/work-items/RE-002-revm-tload-context
for h in research/work-items/RE-002-node115-rust-vendor-wave7-census/w7_evm_alloy_revm_crypto research/work-items/RE-002-node115-revm-alloy-wave18-census/harness; do
    cargo +1.95.0 fetch --locked --manifest-path "$h/Cargo.toml" --target x86_64-unknown-linux-gnu
done
bash "$p/build.sh"
(
    rustc +1.95.0 -Vv
    sha256sum work/tload/{pair/Cargo.lock,pair/src/main.rs,control/Cargo.lock,control/lib_revm/src/lib.rs}
    python3 "$p/check_load.py"
) >work/tload/replay.log
cmp work/tload/replay.log "$p/offline.log"
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 "$p/register.py"
python3 tools/byte_window_overlaps.py
python3 -m unittest tests.test_audit_i3929_harness_same_extent_wave2_115 tests.test_re11_transient_storage115 tests.test_audit_i3929_dep_coverage_wave4_115
```

For first registration, check_load.py --write emits the two evidence
files. Run register.py --apply followed by make catalogue. The read-only
replay above recomputes the records and compares both files byte for byte.
