# RE-001 · Nested blocking captures

Foundation utilities #3906. Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

Which of the 20 [conditional dispatchers](../RE-001-node115-blocking-references/)
send both branches into another blocking operation? Both direct calls in
each of seven dispatchers reach a function in the separate 31-FDE survey
of `base/src/u.rs:531:9`. Each of the seven functions below has a second
scheduler check and two calls to the same inner operation. Their compiler
code enters the runtime unconditionally. The outer mode still selects
whether to enter the first blocking region.

| Parent | Nested function | Capture | State field | Inner work | Equal / bytes |
| --- | --- | --- | --- | --- | ---: |
| 0x26a23d0 | 0x269ab70 | Extra | +0x1108 | 0x26a2810 | 678 / 686 |
| 0x26a25f0 | 0x269ae20 | Slice | +0x1108 | 0x26a2c80 | 621 / 629 |
| 0x4e4a740 | 0x4e35990 | Slice | +0x1108 | 0x4e4a960 | 620 / 629 |
| 0x4e46e40 | 0x4e35c10 | Slice | +0x1c78 | 0x4e4ac70 | 620 / 629 |
| 0x4e49960 | 0x4e35e90 | Extra | +0x1108 | 0x4e4af80 | 677 / 686 |
| 0x4e48ee0 | 0x4e36140 | Direct | +0x1108 | 0x4e4b860 | 630 / 639 |
| 0x4e45a30 | 0x4e363c0 | Extra | +0x1c78 | 0x4e4b3f0 | 677 / 686 |

## Interpretation

Each function reads the height at +0x28 and supplies it with a state
member and two path words to the [existing save operation](../RE-009-node115-current-evm-snapshot/)
through slot `0x64e61d0`. It keeps the returned owned buffer and height
together across the blocking call. The unwind path conditionally frees
the buffer through `0x64df4a0`. The extra and direct variants return a
further 24 bytes. The extra variant loads two more words through a
capture pointer. The slice variant passes three words by reference.
For example, the callee at `0x26a2c80` reads offsets 0, 8 and 16 and
tests the last word as a length before inspecting bytes through the
middle word. Both string and byte slice probes reproduced that caller.
This does not establish UTF-8 validity or the nominal input types.

[captures.rs](captures.rs) uses the integrated MIT `run_maybe_blocking`
and Tokio's adapter. It retains four earlier generic instantiations
because they affect scheduler inlining. The ignored build directory
holds the assembled source. The compact and wide probes differ only in
the state padding. The owned result and unwind behavior are modeled with
String. [save.rs](save.rs) supplies the cross-crate calling convention,
and the three write functions preserve call boundaries. No checkpoint or
application work is implemented by these probes. Only the seven complete
capture functions are compared. They do not overlap existing registrations.

## Reference and corruption checks

* [rebuild.py](rebuild.py) follows both work operands per original parent
  and intersects their destinations with the previous location survey.
  The two state layouts are both tested at each of the seven resulting
  FDEs. Rust 1.95.0 emits complete local FUNC sections in the final
  ThinLTO objects. Taking a public function pointer in an earlier trial
  added a return-register move and missed the target sizes.
* To avoid circular placement, none of the seven functions supplies a
  runtime address. Two pairs of other callers at `0x2700cc0`, `0x2701050`,
  `0x4e44fd0` and `0x4e46b50` supply 20 shared roles. Both witnesses of
  each pair must agree. A fifth caller at `0x3915d30` supplies the save
  and deallocation slots. Use the nearer region before testing either
  state layout. Signed PC-relative fields use destination minus next PC.
  GOTTPOFF operands become MOV immediates using the original register
  and the -0x1130 thread offset.
* The [unlinked compiler bytes](unlinked.bin) agree at 3,727 positions.
  After 198 placements the [registered bytes](placed.bin) agree at
  4,523 of 4,584 positions. All 21 residual PLT32 fields remain zero
  and masked. The first two scheduler checks reach 510-byte functions
  and the other five reach 1,169-byte functions. Neither these nor the
  seven inner work functions receive credit here.
* The [raw comparisons](comparison.json) retain both unlinked and placed
  bytes for the seven wrong layouts. Each fails on the two differing
  displacement bytes of the state offset. The report also keeps all
  seven failed region swaps and the differences for each +8 control.
  The [tests](../../../tests/test_nested_blocking_captures_115.py)
  recheck FDEs and independent callers, reverse all placements and reject
  opcode mutations. Shared runtime, data and unwind identity remain open.
  No full-scope gate changes.

## Reproduction

Use the offline Cargo cache and Rust 1.95.0 on Linux x86-64. Capstone
5.0.7 decodes the independent callers. The two probes compile only.
Tests run independent Rust code. No captured binary runs.
[Offline output](offline.log) includes failed compiler trials.

```bash
export PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=.:tools
p=research/work-items/RE-001-node115-nested-blocking-captures
out=work/3906-nested-blocking
old=research/work-items/RE-001-node115-foundation-blocking
(cd "$p" && sha256sum -c MANIFEST.sha256)
for rep in a b; do
    bash "$p/build.sh" "$out/build-$rep"
    python3 -B "$p/rebuild.py" "$out/build-$rep"
done
CARGO_TARGET_DIR="$PWD/$out/build-b/tokio" CARGO_PROFILE_RELEASE_CODEGEN_UNITS=64 cargo +1.95.0 test --manifest-path "$old/Cargo.toml" --offline --locked --release -j2
CARGO_TARGET_DIR="$PWD/work/3906-map-refs/cargo-tests" cargo +1.95.0 test -j2 --offline --locked --manifest-path src/node115-base/Cargo.toml --test blocking
python3 -B -m pytest -q --tb=short tests/test_{nested_blocking_captures_115,blocking_references_115,first_party_byte_census_115,node115_catalogue,foundation_closure_115,foundation_byte_matches_115,serde_dispatch_references_115,rust_tls_runtime_census_115}.py
unset PYTHONPATH
make doctor verify catalogue-check reproduce
```
