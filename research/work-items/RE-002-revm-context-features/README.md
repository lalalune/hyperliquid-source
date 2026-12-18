# RE-002 #3929 · REVM context features and database indirection

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Dependencies, vendored-crates, foundation allocation. Base 930ad57561.
Can published REVM reproduce the context displacements in five complete
[census](../RE-002-i3929-harness-same-extent-census/) and
[Wave 2](../RE-002-i3929-harness-same-extent-wave2/) negatives?

## Observations

Five existing windows improve from 35 fixed differences to zero. The
positive builds give 3,635/4,019 raw bytes and 3,627/3,627 outside
98 four-byte object relocation fields. No new intervals. The table uses
ELF virtual addresses with exclusive ends, full .text FDEs and complete
post-ThinLTO STT_FUNC sections. Controls count differing fixed bytes in
the closest same-length instance of that role. Dashes indicate untested
variants of the second harness.

| Target | REVM 41.0.0 function | Raw | Fixed | Fields | Two flags | Without rand | By value |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: |
| 0x3879d20..0x387a442 | EthPrecompiles::run | 1570 | 1566 | 65 | 4 | 4 | 7 |
| 0x2668560..0x2668a13 | pre_execution::load_accounts | 1119 | 1115 | 22 | 20 | — | — |
| 0x299c4f0..0x299c6cf | JournaledAccount::incr_balance | 467 | 467 | 3 | 0 | 9 | 0 |
| 0x2997410..0x2997548 | memory::mload | 284 | 284 | 7 | 1 | 0 | 0 |
| 0x2990e40..0x2990f07 | host::selfbalance | 195 | 195 | 1 | 2 | 4 | 2 |

The [existing version survey](../RE-011-node115-revm-version-locations/)
supports 41.0.0. The two locked probes use published code with ThinLTO,
opt-level 3, overflow checks and jemalloc. Both add alloy-primitives/rand
and revm/{optional_balance_check,optional_block_gas_limit,optional_no_base_fee}.
The first probe borrows DummyDb for its first mainnet context. The second
borrows EmptyDB for the Wave 7 transaction. Only the second produces the
1,203-byte load_accounts match. The first gives 1,182 bytes. The locks
use alloy-primitives 1.5.2 and 1.6.1 respectively. No dependency is patched.

Removing only optional_no_base_fee gives the two-flag column. Keeping
all three flags but removing Alloy rand leaves MLOAD unchanged and
breaks incr_balance. Keeping all flags while passing DummyDb by value
breaks run and SELFBALANCE. Two independent builds agree on all extracted
positive candidates, CFI, relocation fields and exception tables. A
one-byte shift and a one-bit flip independently fail for every interval.

## Layout and references

The compiler constants in layout.rs measure MainnetContext with a
borrowed EmptyDB. The cfg spec byte at +0x268 and journal spec byte at
+0x396 agree with the load/store at 0x2668577 and 0x266857e. The journal
at +0x270 and database at +0x398 agree with the adds at 0x2990e6d and
0x2990e74. The four displacements at run +91, +492, +1427 and +1463
address shared memory (+0x3b8), depth (+0x388), the error message (+0x3a0)
and its next word. With EmptyDB by value, depth moves to +0x3a8 and
local state to +0x270. These observations explain the layout dependency.
They do not identify a unique flag set, database implementation or graph.
The two-flag result in particular cannot identify which three optional
booleans the original build used.

* Calls at 0x4320bbf and 0x29a1fb4 reach run and load_accounts.
  Calls at 0x2965ef6, 0x29660eb, 0x29a4a2d and 0x29a4c1a reach incr_balance.
  Tables 0x6441210 and 0x6441f00 select MLOAD via slot 0x51 and different
  SELFBALANCE bodies via slot 0x47. The same compiler body also qualifies
  at 0x2990f10, but its slot 0x64e6ce8 points to 0x5463980 instead of
  0x64e6d58 pointing to 0x4323870. This twin stays excluded. Multiple object
  symbols for MLOAD and incr_balance are counted once.
* Only actual PC32, PLT32, GOTPCREL and TPOFF32 fields are masked.
  All four foldhash thread offsets at +277, +298, +529 and +567 of
  load_accounts use fs:-1400. The catalogue's optional tls_offset check
  rejects these MOV forms. The packet uses the original census kind 23
  comparison and separately checks every complete load/store prefix,
  zero object field, symbol, addend and target displacement. No relaxation.
* All 36 dispatch offsets at 0x79de4c agree with the object table and
  land inside run. The 15 switch bytes at 0x5f4523 and 37 distinct
  resolved literal bases for run agree. Location records include
  revm-context-interface/src/local.rs 221:53 and
  revm-interpreter/src/interpreter/shared_memory.rs 228:25 and 228:45.
  CFI instructions agree excluding trailing zero padding. All 72, 36
  and 20 object LSDA bytes agree at the respective target pointers.
  Independent LSDA end bounds, CIE/personality and full linkage remain open.

## Limits

[records.json](records.json) retains raw differences, masks, controls,
references, helper comparisons and the excluded twin. [offline.log](offline.log)
summarizes the measured build results. The 351-byte lookup at 0x38992a0
still differs from Precompiles::get. Compiler and target sizes differ
for the result converter at 0x5be6a80 (440/732), output drop at 0x38fb640
(71/68), map helpers at 0x2a318d0 and 0x2a32b00 (335/341 and 424/407),
and account lookup at 0x4323870 (1574/1696). Other immediate helpers
including the 711-byte warm-address setter and 414-byte resize path
agree outside their relocations. No helper credit. Unresolved externals,
indirect calls, vtables, private fork changes and the full dependency
denominator remain open. No gate change.

These helper gaps apply to these specific builds. [Dependency Wave 4](../RE-002-i3929-dep-coverage-wave4/)
matches 0x38992a0 with revm-precompile 41.0.0 in its single-CGU library.
[Wave 2](../RE-002-i3929-harness-same-extent-wave2/) matches 0x38fb640
with revm-precompile 36.0.3 and matches 0x2a318d0 in a different build.
The [external slots packet](../RE-002-node115-thinlto-external-slots-link/)
registers 0x5be6a80 under revm-handler 20.0.3. Separate matches do not
establish that these versions can coexist at this ABI. Next compare the
output discriminants and register transfers on both sides of the call
at run +1608 before inferring a private fork change.

## Reproduce

Run at the repository root on Linux x86-64 with fresh work/revm-features.
The probes compile only. Neither captured nor probe executables run.
REVM and the existing harnesses retain their upstream licensing.

```sh
p=research/work-items/RE-002-revm-context-features
for h in research/work-items/RE-002-i3929-revm-alloy-ruint-tls-census/harness research/work-items/RE-002-node115-rust-vendor-wave7-census/w7_evm_alloy_revm_crypto; do
  cargo +1.95.0 fetch --locked --target x86_64-unknown-linux-gnu --manifest-path "$h/Cargo.toml"
done
bash "$p/build.sh"
rustc +1.95.0 -Vv
cargo +1.95.0 -V
python3 -c 'import elftools,platform; print(platform.python_version(), elftools.__version__)'
sha256sum artifacts/node/115/hl-node work/revm-features/{borrow/Cargo.lock,borrow/lib_ra/src/lib.rs,wave/Cargo.lock,wave/src/main.rs}
python3 "$p/verify.py"
python3 "$p/register.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 tools/byte_window_overlaps.py
python3 -m unittest tests.test_audit_i3929_harness_same_extent_census_115 tests.test_audit_i3929_harness_same_extent_wave2_115 tests.test_revm_version_locations_115
make verify catalogue-check
```

Initial generation used verify.py --write, register.py --apply and make
catalogue. Each replaced row retains its prior candidate.
