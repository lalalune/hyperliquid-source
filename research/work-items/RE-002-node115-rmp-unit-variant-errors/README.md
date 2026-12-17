# RE-002 · MessagePack unit variant errors

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

The [HSE3 archive](../RE-002-i3929-harness-same-extent-wave3/) recorded
18 methods of 118 bytes each. Each had one wrong byte outside the
relocations. At offset 105, the old template stored 1 as the error
tag. A Rust build using the [action types](../RE-010-alt-action-deserializers/)
produces four result layouts and three distinct expected messages.
All 1,692 non-relocation bytes now match. The raw total changes from
1,678 to 1,696 of 2,124. The 108 four-byte fields keep their compiler
placeholders. None of the functions is raw exact.

| Compiler payload | Result tag | Expected variant | HSE3 pair | Global vote witness |
| --- | ---: | --- | --- | --- |
| VoteGlobalAction | 134 | tuple | 0x18beac0, 0x3046af0 | 0x4892b50 |
| VoteGlobalAction | 134 | struct | 0x18bec30, 0x3046c60 | 0x4892d40 |
| SetGossipPriority | 4 | struct | 0x18bed20, 0x3047150 | 0x4893030 |
| SetBole | 20 | struct | 0x18befa0, 0x3046dd0 | 0x4892dc0 |
| GossipPriorityGasAuctionChange | 3 | struct | 0x18bf120, 0x3046f50 | 0x48931b0 |
| VoteGlobalAction | 134 | newtype | 0x18bf500, 0x30477b0 | 0x4893c10 |
| SetGossipPriority | 4 | newtype | 0x18bf600, 0x3047eb0 | 0x4893590 |
| GossipPriorityGasAuctionChange | 3 | newtype | 0x18bf800, 0x30474b0 | 0x4893d10 |
| SetBole | 20 | newtype | 0x18bfa00, 0x3047b30 | 0x4893910 |

## Disambiguation

* The source methods in rmp-serde 1.3.0 `decode.rs` report that the
  decoder encountered a unit variant where it expected a tuple,
  struct or newtype. For a fixed result type the three methods have
  identical instructions. The relocation at offset 16 names a Rust
  string descriptor. Follow both the compiler's R_X86_64_64 and
  the target's R_X86_64_RELATIVE pointers and compare the descriptor,
  length and bytes. Verify the Expected table at offset 28 and
  formatting bytes at offset 88. This rejects 24 incorrect method
  assignments that passed a code comparison.
* The [verifier](rebuild.py) scores 12 groups covering 62 complete
  compiler symbols at each site. It retains the original HSE3 comparisons
  in [comparison.json](comparison.json). It checks 92 call operands,
  including the tuple and struct cases in two 5,016-byte vote callers.
  The newtype result with tag 134 is exercised by a single-variant
  [payload probe](unit.rs). Both target callers reach 351-byte readers
  with the literal `VoteGlobalAction` at 0x454da0. No claim is made
  about the full enclosing type or any individual generated visitor
  when several compile alike.
* All nine third copies are existing [global vote](../RE-008-alt-global-votes/)
  records. Five archived symbols differ from the data-backed role.
  At 0x4892d40 a tuple label corresponds to struct data. At 0x4893c10
  a tuple label corresponds to newtype data. At 0x4893590, 0x4893910
  and 0x4893d10 struct labels correspond to newtype data. Preserve
  these as separate observations. No extra credit is assigned here.
* Each group's two peers are checked against the first site with the
  [callee audit](../RE-005-node115-reuse-callee-audit/), including GOT
  lookups. Its displacement-only classification applies to callees.
  No masking or operand placement enters the raw source comparison.

## Replay

Use Rust 1.95.0, Python with Capstone, and an empty directory for
each build. The dependency lock and harness are copied unchanged.
Add the probe only to the copy. The direct binary is compiled as
a control, the unit binary materializes the 134 newtype case and
the tests run only new Rust probe code. The node is never executed.

```sh
set -e
p=research/work-items/RE-002-node115-rmp-unit-variant-errors
a=research/work-items/RE-010-alt-action-deserializers
(cd "$p" && sha256sum -c MANIFEST.sha256)
top=$(mktemp -d)
mkdir -p "$top/$a"
cp -a "$a/harness" "$top/$a/"
ln -s "$PWD/src" "$top/src"
ln -s "$PWD/research/work-items/RE-012-node115-tuple-line-writers" "$top/research/work-items/"
cp "$p/unit.rs" "$top/$a/harness/src/bin/"
for i in 1 2
do
  d="$top/$i"
  mkdir -p "$d/units" "$d/empty"
  export CARGO_HOME="$d/empty" CARGO_TARGET_DIR="$d/build" CARGO_BUILD_JOBS=2
  export RUSTFLAGS="-C save-temps -C symbol-mangling-version=v0"
  m="$top/$a/harness/Cargo.toml"
  for probe in direct unit
  do
    cargo +1.95.0 rustc --release --locked --offline --target x86_64-unknown-linux-gnu \
      --bin "$probe" --manifest-path "$m" -- -Clinker=true
  done
  find "$d/build/x86_64-unknown-linux-gnu/release/deps/" -name 'unit-*.rcgu.o' \
    ! -name '*no-opt*' -exec cp {} "$d/units" \;
  python3 -B "$p/rebuild.py" --objects "$d/units"
  cargo +1.95.0 test --release --locked --offline --target x86_64-unknown-linux-gnu \
    --bin unit --manifest-path "$m"
done
```

The [offline log](offline.log) includes both object sets and test
results. Each replay rejects 1,692 single-byte corruptions, 36
one-byte shifts and 108 omitted fields. The Rust tests exercise all
three messages, truncated labels, a valid unit and value, and a nested
valid payload. Remaining gaps include link operands, complete caller
types, the original dependency graph and whole-ELF equality.
