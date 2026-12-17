# RE-002 · Action readers and result cleanup

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

The [direct action reader](../RE-010-alt-action-deserializers/harness/)
instantiates five generic methods which fix literal differences in
six existing HSE windows. The two NonZero readers share a compiler
template. The [comparison](comparison.json) keeps the original
measurements, every equal-size compiler trial, all qualifying FDEs
and independent caller and callee checks.

| Node #115 FDE | Earlier packet and index | Compiler candidate | Raw before | Raw after |
| --- | --- | --- | ---: | ---: |
| 0x17ba4c0 | [HSE3](../RE-002-i3929-harness-same-extent-wave3/) 20 | SetBole enum decode | 378/413 | 379/413 |
| 0x17f9370 | [HSE2](../RE-002-i3929-harness-same-extent-wave2/) 102 | NonZero u32 extension | 262/291 | 265/291 |
| 0x2f7dc40 | HSE2 486 | NonZero u32 extension | 262/291 | 265/291 |
| 0x188cbb0 | HSE2 119 | MessagePack outcome vector result drop | 212/253 | 224/253 |
| 0x1d94c30 | [HSE](../RE-002-i3929-harness-same-extent-census/) 892 | JSON SetBole result drop | 63/83 | 65/83 |
| 0x22a8690 | HSE 923 | Option of RawRateCurve JSON decode | 411/437 | 413/437 |

All six exact-extent methods remain partial. The unmodified Rust
sections match 1,611 of 1,768 raw bytes, up from 1,588. All 1,600 bytes
outside the 42 compiler relocation fields match. The 168 operand bytes
stay unresolved. The original dependency owners are preserved.

## Independent checks

* The 5,114-byte [global vote](../RE-008-alt-global-votes/) visitor
  at 0x2871710 reaches 0x17ba4c0 at operand 684. Both SetBole enum
  access paths are checked against the complete 1,747-byte and 831-byte
  visitor destinations.
* Two 759-byte [newtype callers](../RE-010-i3912-direct-action-decoders/)
  at 0x17c1880 and 0x2f61fe0 call the NonZero readers at operand 679.
  Check their Expected tables and 25-byte formatters, including the
  13-byte literal `a nonzero u32` at 0x9451ad.
* At 0x1af4260 the 1,902-byte outcome vector caller has three direct
  cleanup calls. All three compiler relocations name the same result
  drop. Verify all seven jump-table arms in both matching copies.
* At 0x1df8ae0 the 8,561-byte JSON caller has four calls to the
  SetBole drop and two calls to the optional curve decoder. Check the
  curve name and the entire 5,387-byte visitor at 0x1e889a0 against
  fresh compiler output. The similar 0x4519bc0 decoder references
  a different 5,469-byte visitor at 0x4020700. The [callee
  audit](../RE-005-node115-reuse-callee-audit/) rejects its reuse and
  it receives no credit. Displacement comparisons of callees are
  distinct from the raw and relocation counts above.

These observations constrain emitted methods and call edges. No
claim is made about the original crate graph or the complete ELF.

## Offline replay

Use Rust 1.95.0, GNU c++filt with Rust support, and Python with
Capstone. The [log](offline.log) records two independent Cargo
target directories. The harness and node are never executed.

```sh
set -e
p=research/work-items/RE-002-node115-rmp-action-result-readers
m=research/work-items/RE-010-alt-action-deserializers/harness/Cargo.toml
(cd "$p" && sha256sum -c MANIFEST.sha256)
for i in 1 2
do
  export CARGO_TARGET_DIR=$(mktemp -d)
  export CARGO_BUILD_JOBS=2 RUSTFLAGS="-C save-temps -C symbol-mangling-version=v0"
  cargo +1.95.0 rustc --release --locked --offline --target x86_64-unknown-linux-gnu \
    --bin direct --manifest-path "$m" -- -Clinker=true
  python3 -B "$p/rebuild.py" --objects "$CARGO_TARGET_DIR/x86_64-unknown-linux-gnu/release/deps"
done
```

The verifier rejects 1,600 one-bit compiler corruptions, 42 omitted
fields and 12 one-byte source-window shifts. It also checks all old
literal differences against the replacement compiler sections.
