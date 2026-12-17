# RE-002 · serde_json numeric parsing

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

The [offline probe](probe/Cargo.toml) compiles serde_json 1.0.140
with overflow checks under Rust 1.95.0. Seven [existing FDEs](windows.json)
retain their registered source digests. The [object bytes](source-code.bin)
match 2,835 of 3,048 positions. All [3,048 linked bytes](linked-code.bin)
match independently with zero masks. No trial contributes.

| Entry | Role | Before | After |
| --- | --- | ---: | ---: |
| 0x5c50e60 | parse_decimal | 638 | 698 |
| 0x5c51120 | parse_integer | 596 | 631 |
| 0x5c515f0 | parse_exponent | 605 | 648 |
| 0x5c51b90 | parse_long_integer | 436 | 471 |
| 0x5c52460 | parse_decimal_overflow | 315 | 339 |
| 0x5c525c0 | parse_exponent_overflow | 162 | 167 |
| 0x5c54c30 | invalid_value | 83 | 94 |

## Binding evidence

* Eight ordered panic Locations match one sequence starting at
  0x64c2030, including both file paths mapped to the observed
  Mainnet z_vendor/serde_json directory. A separate 1.0.154 build
  in the same profile gave read.rs line 597 column 9 on the
  increment. The target and 1.0.140 use line 570 column 9.
  Identical unlinked code across versions does not settle provenance.
* The 309-entry, 2,472-byte POW10 array is unique. Its final entry at
  0x945ef8 shares the bits of a mergeable constant. Excluding this
  non-mergeable array leaves a single aligned eight-byte occurrence
  at 0x458ea0. Negative zero has eleven aligned occurrences. A second,
  disjoint 167-byte parse_exponent_overflow at 0x2f1b110 places the
  same cst8 operand at 0x459458. That witness receives no credit.
  The three 16-byte constants each have one aligned occurrence.
* Recheck each overflow-panic method from the pinned libcore object
  against its own message and the common panic_fmt slot. The
  [wrapper census](../RE-002-node115-serde-json-helper-link/) supplies
  candidate addresses. Code order places peek_error immediately
  after ParserNumber and error immediately after exponent overflow.
  Verify the independent position call, syntax slot, ErrorCode drop
  and cleanup calls in both wrappers. The [report](linked-comparison.json)
  retains the field evidence. Earlier trial and partial records remain
  unchanged.
* The two Error specialization sections have identical unlinked bytes.
  The [prior error table result](../RE-002-node115-json-error-tables-link/)
  locates invalid_type at 0x5c54bd0. ParserNumber confirms that placement.
  The next aligned method uses invalid_value, whose distinct compiler
  literal lands at 0x446a6b. Substituting the invalid_type literal
  changes the final comparison. The historical census name remains
  a source alias.

## Offline replay

```sh
p=research/work-items/RE-002-node115-json-numeric-link
CARGO_BUILD_JOBS=1 python3 -B "$p/rebuild.py" --build-dir work/json-numeric
python3 -B "$p/rebuild.py" --objects work/json-numeric/release/deps
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Three offline builds produced the same hashes. Replay applies 31
PC32, 18 PLT32 and 18 GOTPCREL fields. All 67 individual shifts fail
with 69 differences. All 973 alternate bindings fail with 2,948
differences. Seven shifted entries, a displaced Location sequence
and the other read.rs coordinate fail. Separate checks rejected all
3,048 one-byte source mutations and three conflicting registry rows.
No captured executable ran. Other parser methods and the full
dependency graph remain open.
