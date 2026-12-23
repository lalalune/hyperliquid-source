# RE-010 #3919 join BOLE pair lookup, decimal conversion and record cap

Exchange, part-exchange-04. Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `0010df541247368a9c7a766b44da5b31c066b551` plus the lib.rs digest in
offline.log. All addresses are original ELF VAs.

## Evidence

Change types: non-ui

Proof of change: Previously the only Rust unit, src/node115-bole-record-bound/lib.rs,
accepted an already successful scale result. Its no_std crate uses core only
(no Cargo dependencies). Metadata::selected_bound now joins the two indexed
reads and decimal conversion to caller_factor and bound. Its Bound can feed
build_record and selected_record unchanged. Both record writers still take
initialized opaque bytes and do not validate independently supplied fields.

Observed in disasm.txt and offline.log, with actual .eh_frame records,
full linear decodes and direct branch destination checks across three FDEs,
five RIP-relative calls resolved through R_X86_64_RELATIVE, and 122 selected
instructions retained without operand masks:

* 0x2c808ab floors R8 to one via carry. No call, jump or R8 write intervenes
  after the adc before 0x2c809b1. RSI comes from R14 and R9 from RBX.
  The middle of three pushes supplies R15 at constructor entry RSP+16.
* After seven pushes, 0x449bd61 loads this pointer at RSP+0x48 into RDX.
  RSI saved in R15 must be below [RDX+16] or execution branches to 0x449beff.
  The qword at [RDX+8] plus 32 times the index selects the row whose first
  qword becomes RSI. R9 becomes RDI. RDX still holds the same metadata
  pointer at the 0x449bd8f call to 0x434f580.
* The helper checks RSI against [RDX+40] before reading a 344-byte row
  via [RDX+32]. Missing row goes to 0x434f64f. Byte 73 minus byte 72
  branches on borrow to 0x434f63a. Bits 0 through 3 select factors 10,
  100, 10000 and 100000000. Remaining exponents require bit 4, a
  nonoverflowing multiply by 10^16 and no higher bits. Thus 19 succeeds,
  20 fails, and 32 cannot alias zero. Both arithmetic errors go to
  0x434f63a. Unsigned division uses 32 bits only if both high halves
  are zero, otherwise 64 bits.
* Only after the helper returns does 0x449bd98 load 10^18 for division
  by the saved factor. Unsigned minimum then multiplication gives the
  capped pair of fields. Even zero amount and factor above 10^18 cannot
  bypass a bad scale. This ordering is the edge tested here.

Pair, token and amount are inferred roles consistent with
[asset lookups](../RE-004-i3908-b2-asset-lookups/),
[caller](../RE-010-node115-exchange-bole-order/) and
[record handoff](../RE-007-node115-bole-record-bound/).
Errors label native failure edges. The Rust Result does not reproduce panic,
unwind or cleanup. Input slices represent valid initialized storage on x86-64.
The converted factor starts after floating conversion.

Test results: Seven tests in each profile, formatting and Clippy passed.
The separate optimized Rust oracle divides repeatedly and rounds a capped
u128 product down to a multiple of the factor using the target cap immediate.
All 65,536 byte pairs cover 32,640 borrows, 27,966 power overflows and
4,930 successes. Each success uses six amounts and five factors, each
failure two inputs, for 269,112 comparisons. Three single-bit corruptions
of actual instructions fail decoded field checks before any listing comparison
on the mutants. Tests also exercise indices at length and above 32 bits.

Runtime logs: offline.log and tests.log (Cargo test lines only, debug then release).
Run from repository root with Capstone 5.0.7 and pyelftools 0.32.

```sh
p=research/work-items/RE-010-node115-part-exchange-04-proof
m=src/node115-bole-record-bound/Cargo.toml
export CARGO_BUILD_JOBS=2 CARGO_TARGET_DIR=$PWD/work/ex04/target
make doctor
cargo +1.95.0 fmt --check --manifest-path "$m"
cargo +1.95.0 test --offline --locked --manifest-path "$m"
cargo +1.95.0 test --release --offline --locked --manifest-path "$m"
cargo +1.95.0 clippy --offline --locked --manifest-path "$m" --all-targets -- -D warnings
python3 "$p/verify.py" >work/ex04/replay.log
diff -u "$p/offline.log" work/ex04/replay.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
make verify
```

Static target analysis only. The oracle checks inferred semantics against
independently authored Rust (MIT). No native execution, compiler-byte match,
new registerable window or gate claimed. The helper already has coverage.
The constructor's refusal cleanup and unwind codegen remain open as recorded
in [the earlier negative result](../RE-004-i3908-b14-token-users-and-pairs/).
A next question is which ownership layout yields both cleanup forms.
