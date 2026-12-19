# RE-007 · Leverage limit comparison parent

Issue #3916, component `risk`, based on 3e9acc25d9. Linux x86-64
`artifacts/node/115/hl-node` #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
All addresses are original ELF virtual addresses. The question is which
source and build reproduce 0x38b5600, the parent that
[RE-007-node115-margin-comparison](../RE-007-node115-margin-comparison/)
left unmatched.

## Observations

0x38b5600..0x38b5969 is one complete .text FDE, 873 bytes. Direct calls at
0x3f17e53 and 0x4477dae reach it. It calls the four registered folds in
this order: 0x37c1b60 at 0x38b5831, 0x37c0890 at 0x38b58fe, 0x37c0bf0 at
0x38b5920 and 0x37c0de0 at 0x38b594a. It passes them no closure address.

Each iterator setup sets a flag, skips or performs the tree length load,
then copies the flag into the register it keeps:

| Address | Instructions |
| --- | --- |
| 0x38b563b..0x38b5647 | `setne dl`, `je`, `mov r8,[rcx+0x18]`, `mov r12b,dl` |
| 0x38b575e..0x38b5769 | `setne al`, `je`, `mov rdx,[rcx+0x18]`, `mov bl,al` |

## Comparison

All builds use rustc 1.95.0 with LLVM 22.1.2 at opt-level 3 with overflow
checks on. The 873-byte row is the build that verify.py credits.

| Probe build | Parent bytes | Result |
| --- | ---: | --- |
| colocated, 9 codegen units | 873 | 857 raw equal, 857/857 outside the four call fields |
| colocated, rows returned as `Entries` | 869 | rejected |
| own module, 9 codegen units | 759 | rejected |
| own module, 16 codegen units | 880 | rejected, closure address in rsi |
| colocated, 16 codegen units | 880 | rejected, closure address in rsi |

In the credited build, each parent call relocation names the fold that is
relocation-qualified against the target fold at that call's destination.
Each fold agrees at 449 of 449 positions outside its eight relocations,
which the earlier packets also found at 16 codegen units. The same build
twice gives identical parent and fold bodies.

## Inference and limits

`src/clearinghouse/src/margin_comparison.rs` now builds each table's rows
inside a one-field `Rows` wrapper. Its behavior and the crate tests are
unchanged. The wrapper reproduces both flag copies. With rows returned as
`Entries` directly, the source sets r12b and bl in place and the parent
is 869 bytes.

verify.py generates the probe crate. It appends the non-test items of
margin_comparison.rs to margin_resolver.rs and merges their imports. This
is a partition device, not a claim about the original module tree, which
is unknown. With `-Zprint-mono-items`, the parent and the folds share
codegen unit 6 of 9. With 16 units the parent is in unit 07 and the folds
in unit 09. In the probe, the folds lose the closure address only when they
share the parent's unit, as #115 shows. The other unit counts tried give
1,316 bytes (2), 759 bytes (4 to 8 and 10 to 12) or 880 bytes with the
closure address (13 to 16, 20, 24 and 32).

The parent is relocation-qualified, not raw-equal: its four call fields
depend on link layout. Helper bodies 0x37c9030 and 0x3cd80d0, Location
data, exception metadata and whole-component identity remain open.

The window uses component `risk`, the same as its folds. RE-001 denominator
inventories trace 0x38b5600 under `dex-registry` through its caller 0x4477d00.

## Shared users

The source change also touches two packets that build margin_comparison.rs:

- [RE-007-node115-margin-comparison](../RE-007-node115-margin-comparison/):
  records.json is regenerated. Its digests for margin_resolver.rs and
  margin_tiers.rs had been stale since a6ef75d540, c1a646ccef and
  216af3300c. Its four fold bodies and source.hex are unchanged. Its parent
  build is now 880 bytes, which was 876.
- [RE-001-i3906-a-comparison-entry](../RE-001-i3906-a-comparison-entry/):
  main.rs imports `margin_tiers` for the wrapper. verify.py copies
  margin_owned.rs, which margin_resolver.rs has required since those commits.
  Rebuilt, the probe links helpers at new addresses, so body.bin and
  records.json are regenerated. The comparison is unchanged at 271 of 297
  bytes raw equal and 269 of 269 outside the relocations. Its registry
  digest is updated to match.

Five sibling packets (first-tier, margin-search, margin-resolver,
margin-consumers and position-summary) fail with stale records.json digests
on 3e9acc25d9 both before and after this change. They do not build
margin_comparison.rs and are left for their owners.

## Evidence

Change types: non-ui

Test results: [offline.log](offline.log) on Linux x86-64 with rustc 1.95.0
and LLVM 22.1.2. This packet, both shared users, the placement listing, the
unit tests and `cargo test` for the clearinghouse crate passed.

Proof of change: this packet registers 0x38b5600..0x38b5969, 873 bytes.
[source.hex](source.hex) contains only compiler output. verify.py checks the
target digest, both FDE extents and callers, the flag sequences, the four
linked call destinations, and all four folds in the same build.

Runtime logs: [offline.log](offline.log) lists eleven rejected parent
controls: seven byte, field and window controls and the four other builds.
No captured program was run.

```sh
P=research/work-items/RE-007-node115-margin-comparison-parent
objdump -d -Mintel --start-address=0x38b5600 --stop-address=0x38b5969 artifacts/node/115/hl-node
python3 "$P/verify.py"
python3 research/work-items/RE-007-node115-margin-comparison/verify.py
python3 research/work-items/RE-001-i3906-a-comparison-entry/verify.py
cargo +1.95.0 test --offline --locked --manifest-path src/clearinghouse/Cargo.toml
(cd "$P" && sha256sum -c MANIFEST.sha256)
```
