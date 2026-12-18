# RE-004 / Issue #3908 — upper relative-price divisors

Linux x86-64 node #115, ELF VA, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Started at e2e5b6199c; replayed after sync to 26e32b03f3. Can the two upper price adjustments link directly to
independently compiled, metadata-backed divisors and retain their code?

## Evidence

| #115 complete FDE | linked Rust function | raw equal | disp32 fields | registry change |
| --- | --- | ---: | ---: | --- |
| 0x5a00e70..0x5a00fb1 | perp_relative | 282/321 | 10 | none |
| 0x5a00fc0..0x5a01101 | spot_relative | 282/321 | 10 | none |
| 0x5a01110..0x5a0130b | perp_divisor | 495/507 | 4 | independent comparison |
| 0x5a01310..0x5a015b0 | spot_divisor | 651/672 | 7 | independent comparison |
| 0x63efe40..0x63efeb1 | round | 106/113 | 2 | shared dependency, none |

Each row compares a separate linked STT_FUNC with one FDE. The two new
comparisons cover 1,179 bytes, including 1,135 outside relocation fields.
All differences are inside the 11 recorded PC32 and GOTPCREL fields.
Zero raw-identical windows added. No twin reuse, source edits at build
time, operand placement or callee identity credit. The registry retains
the earlier caller comparisons separately. This packet only uses its own
unmodified compiler output for the callers.

The [previous perp](../RE-004-i3908-spot-meta-and-px-diff/perp-divisor-native/README.md)
and [spot](../RE-004-i3908-spot-meta-and-px-diff/spot-divisor-native/README.md)
projections measured 497 and 659 bytes. Both now use the existing
five-digit scale crate. The perpetual build without the post-subtraction
invariant produced 504 bytes, branching on subtraction flags. Checking
the size bound after subtraction also preserves rejection in a build
without overflow checks. With checks enabled this yields the separate
compare against seven at 0x5a0129f. For spot, using the nonzero checked
power, copying the two indices after borrowing the token slice and
checking both tokens through one accessor reproduces the overflow
branches and the order of the metadata loads. An ordinary u64 power
followed by a nonzero unwrap produced 696 bytes in exploration.

## Bindings and limitations

The direct calls at 0x5a00f53 and 0x5a010a3 select the perpetual and
spot divisor respectively. Both callers load the same seven constants
(eight reads each, including two at 0x459090). GOT 0x64e1890 resolves
to round. Its two vector literals also match. All operand widths,
literal bytes, resolved destinations, .rela.text records from the link,
raw differences and hashes are in records.json. bodies.bin concatenates
the linked functions in table order. Source addresses describe this build
only. Rebuilds independently resolve the fields again.

* Perp checks namespace and local row, then reads the size precision
  at byte 29 of a 32-byte row. GOT 0x64df830 reaches Option unwrap at
  0x1680c10 and 0x64df848 reaches subtraction overflow at 0x1681e40.
  Locations 0x64768a8 and 0x6478258 name perp_meta.rs 163:38 and 287:28.
* Spot first calls through 0x64e6a78 to 0x3d1a200. A fixed tick of
  1,000 bypasses the token reads. Otherwise the quote byte at +73 minus
  the base byte at +72 in 344-byte rows sets the decimal cap. Overflow
  of the power keeps the significant-digit scale. 0x64768d8, 0x6476678
  and 0x6476a30 name spot_meta.rs 119:33, 590:25 and 1055:9. Bounds
  failure uses 0x64df620 to 0x1680cbf. Unwrap and subtraction share the
  two panic destinations above.
* The five compiler Locations name native_ticks.rs and differ from
  #115. The linked fixed_step is a 150-byte safe implementation using
  the crate's borrowed FixedTickIndex. The target helper is 180 bytes.
  Its internals, panic transitive calls and data placement remain open.
  No vtable references occur in these five bodies. Neither these
  comparisons nor the mapped inventory establish a component total.
  Helper, whole-component and whole-ELF identity remain unproved.

Field names are inferences from the earlier
[perp](../RE-001-pow10-scale-01110-115/README.md) and
[spot](../RE-001-spot-scale-select-1310-115/README.md) analyses.
The new Rust projections cover the accessed fields. The fallible APIs
share the same adjustment arithmetic. The probe imports that module
and links the crate for metadata and the actual lookup. Only the Rust
tests run. Neither the probe nor captured programs run.

## Replay from the root

Python 3.12, GNU readelf and objdump 2.42, rustc 1.95.0 (59807616e),
edition 2021 probe, opt-level 3, ThinLTO, overflow checks enabled,
tikv-jemallocator 0.6.0. The integrated library retains its edition.
All six external packages resolve through `[patch.crates-io]` to existing
licensed vendor trees; the lockfile has no registry sources (RR-03).
The final probe was cleaned and rebuilt again; both links reproduce the saved
bodies and reference records exactly. Upstream jemallocator emits two
`unexpected_cfgs` warnings on this compiler; they do not affect the comparison.

```sh
D=research/work-items/RE-004-i3908-b-ticks
python3 "$D/verify.py" --rebuild
python3 -m unittest -v tests.test_assets_b_ticks_115
cargo +1.95.0 test --offline --locked --manifest-path src/node115-assets/Cargo.toml --target-dir work/activation-build
cargo +1.95.0 test --release --offline --locked --manifest-path src/node115-assets/Cargo.toml --target-dir work/activation-build --test upper_ticks
python3 tools/byte_window_overlaps.py
sha256sum -c "$D/MANIFEST.sha256"
```

See offline.log for local results with build chatter and timings removed.
The controls cover every spot displacement, an altered opcode and literal,
truncation, wrong divisor, redirected GOT, decimal boundaries, malformed
metadata, fixed override, halfway rounding and saturation. Next compare
the physical lookup table projection and the panic data separately.

Repository validation: `make verify`, `make reproduce` and
`make catalogue-check` passed. The full `make test` run was interrupted
before the assets tests: `test_assets_behavior_differential_115.py` invokes
the captured-code interpreter, outside this worker's static-only scope.
`repository-tests-incomplete.log` retains that incomplete run; it is not a
full-suite pass. The three `test_assets_b_*_115.py` packets pass through
`tools/run_tests.py --only` (14 tests), and all assets Rust tests pass offline.

## Interrupted merge recovery (2026-12-18)

Replayed the live probe, six packet controls, all 14 assets-b packet tests,
assets offline Rust tests and six release upper_ticks tests after resolving
the interrupted merge with d51b3902a4. The overlap checker exited 0 with
empty output; both registry evidence/source pins survived the semantic merge.
`recovery.log` retains the output. The attempted full `make test` was stopped
after four test files, before captured-code emulation, and remains incomplete.
No new windows or gates are claimed by this recovery.
