# RE-005 #3912 — Tagged trailingStop output and growth at 0x46d4190

Component `action-wire`. Linux x86-64 node #115, `artifacts/node/115/hl-node`,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source baseline `979e2fa219541d989738686f494d3d5c00d0d557`. The two Rust
source files, lockfiles and interpreter were unchanged through
`dc3762c37f1a9d3f19940c5e6920c6e19b5dfe07` before applying this change.

Does the register allocation difference in the [previous Rust object](../RE-005-node115-m-action-wire-a/README.md)
affect emitted bytes, reservation requests or state under the same helper bindings?
Does the integrated order codec reproduce those bytes? Partial behavioral result.
No new or replaced window and no gate change.

## Evidence

All addresses are ELF virtual addresses. The interpreter verifies the full
capture digest, actual FDEs, escape and hexadecimal table relocations, overflow
slot and jump table entry. [report.json](report.json) lists all eight interpreted
FDEs. At 0x36aef77 the dispatcher subtracts 0x86 from the tag 0xdf. Entry
89 at 0x799f50 contains `0d 77 f1 02` relative to 0x799dec. The selected
arm adds 8 to the payload pointer at 0x36b14f9 and calls 0x46d4190 at
0x36b1558. The complete writer FDE ends at 0x46d4bfb. The tagged opening,
key, u32, string, px newtype and closing helpers are interpreted from #115
at 0x471ba50, 0x4713ba0, 0x46ef430, 0x46708b0, 0x4598b80 and 0x4719120.

The synthetic records put the retracement selector at payload +0 and its
string at +8, size at +0x20, optional price at +0x38, asset at +0x50,
and side and reduction flags at +0x54 and +0x55. Each string uses
capacity, pointer and length. Only valid selector bytes 0 and 1 are tested.
The layout and field names are interpretations of the loads and referenced
slices. The code preserves string contents, including numeric-looking text.

- At 0x46d44d2, `41 80 7d 00 00 74 2a` selects the inline pct branch
  for zero. The other path calls 0x4598b80 with px.
- At 0x46d45c8, `49 8b 37 4c 39 e6` loads capacity before the comparison.
  The old object at +1080 compares memory directly. Both take the growth
  edge with the same requested length and additional count when no capacity
  remains for the opening pct quote. Both the full-buffer edge
  (0x46d4a73) and the available-space edge were exercised.
- At 0x46d479c, `31 c0 49 3b 45 38 71 28` tests the optional capacity
  after the key. The only overflowing subtraction uses 0x8000000000000000.
  It reaches `c7 04 30 6e 75 6c 6c` at 0x46d47bf. The other branch emits
  quoted text, including an empty string. The object loads the writer
  pointer before this branch and the node loads it on each arm.

## Comparison and implementation

[verify.py](verify.py) uses the repository's offline Python decoder and
interpreter. It never executes the captured ELF. It checks all unmodified
byte differences against the registered 2,667-byte Rust object from
RE-005-node115-m-action-wire-a. Exactly 1,534 raw bytes agree and 25 of 61
relocation fields move. No masks or normalized credit. It then models that
object at a separate decoder address (0x70000000) and routes only the
0x36b1558 call there in the second run. The 61 original four-byte object
relocations use the corresponding #115 helper and data addresses with
addend -4. These common bindings are an explicit assumption for this
comparison. They test caller behavior, without independently establishing
helper identity or reproducing the original link. No ELF is edited or emitted.

The only hooks are successful Vec growth (0x43bd910, capacity chosen as
max of required size, doubled capacity and 8), memcpy (GLOB_DAT 0x64df508)
and termination at the checked-add panic (0x64df520). Allocator and panic
internals, unwinding, invalid discriminants and other action arms are excluded.
The two interpreters share decoder semantics, so a common interpreter
error could escape detection. The mutation controls change one byte in
decoder memory only. All four alter the observed output.

[Pairs](pairs.tsv) lists the original and object instruction counts and the
common reservation trace as current length plus requested bytes. The two
writers agreed on output, return value, formatter depth and has-value flag
in all 374 capacity cases and 32 additional stack/heap fill checks. The
374 cases made 725 reservation calls on each side. Cases 0 and 8 sweep all
starting capacities from zero through output length plus one. Four depth
failures agreed on the partial output and state. Of 634 decoded instructions
in the node writer, 620 were visited. The 14 missing are listed explicitly,
including underflow and error paths. No general equivalence follows.

Previously the integrated `OrderAction` in `src/action-wire/src/user/orders.rs`
handled both MessagePack forms but lacked the tagged pretty writer.
`write_trailing_stop_pretty_json` appends this representation using the
same escaping, keys and formatter state as `src/l1-shared/src/agent_wire.rs`.
Its local API returns false on unrelated orders and translates a checked
indentation panic into the existing IndentOverflow error. It preserves the
partial prefix on nested overflow. No new dependencies, signing or dispatch
side effects. This is a behavioral implementation, separate from the older
compiled object. Byte identity and reproducibility of two Linux builds of
this new implementation have not been measured.

[Vectors](vectors.tsv) contains asset, buy, size, reduce, selector,
retracement text, optional price, indent, depth, prefix and output. Strings
and byte slices are hexadecimal. A dash means absent. Sixteen vectors
exercise both selectors, both flags, u32 boundaries, all C0 controls,
UTF-8, tabs, spaces, empty indent and nonempty prefixes. The Rust test
decodes both MessagePack forms and checks every initial capacity from
prefix length to output length plus one, for 9,612 output comparisons.
The overflow and unrelated-order checks are separate. The shared agent
fixture suite also passed. See [offline.log](offline.log).

## Reproduce

From the repository root with the proposed files applied. Observed on
macOS arm64 with Python 3.12.14, GNU binutils 2.47.20260726 and rustc/Cargo
1.95.0. Rust tests ran on the host. The Linux target was type-checked only.
The original run used isolated copies of the two affected crate sources
and the existing dependency paths. The log redacts the workspace prefix.

```sh
p=research/work-items/RE-005-i3912-pair23-A-trailing-stop
(cd "$p" && shasum -a 256 -c MANIFEST.sha256)
python3 -B "$p/verify.py"
objdump -M intel -d --start-address=0x36b14f9 --stop-address=0x36b1562 artifacts/node/115/hl-node
objdump -M intel -d --start-address=0x46d4190 --stop-address=0x46d4bfb artifacts/node/115/hl-node
readelf -Wr artifacts/node/115/hl-node | grep '064df508'
export CARGO_TARGET_DIR="$(mktemp -d "$PWD/work/ts-3912.XXXXXXXX")"
export CARGO_BUILD_JOBS=1
cargo +1.95.0 test --manifest-path src/action-wire/Cargo.toml --offline --locked --test trailing_stop_pretty_115
rustc +1.95.0 --test --edition=2021 src/l1-shared/tests/agent_wire_emulation_115.rs \
  -L "dependency=$CARGO_TARGET_DIR/debug/deps" \
  --extern l1_shared="$(echo "$CARGO_TARGET_DIR"/debug/deps/libl1_shared-*.rlib)" -o "$CARGO_TARGET_DIR/test_agent_wire"
"$CARGO_TARGET_DIR/test_agent_wire"
cargo +1.95.0 check --manifest-path src/action-wire/Cargo.toml --offline --locked --test trailing_stop_pretty_115 --target x86_64-unknown-linux-gnu
```

The identity gate remains open. Next compare the independent Linux callee
bodies, in particular the px writer and serializer start, then test whether
their inlining choices account for the remaining caller differences.
