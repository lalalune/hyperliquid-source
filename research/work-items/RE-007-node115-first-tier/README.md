# RE-007 · First margin tier in node #115

Issue #3916, component `risk`, based on `5a38b9ea529a0ef9c262b9f4e3df2a61520b2055`.
Linux x86-64 `artifacts/node/115/hl-node` SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

## Observations

The existing [margin-table packet](../RE-007-node115-clearinghouse-margin-user-state/)
identified the reader. Its high-level model returns an owned tier or an error.
This experiment asks which storage traversal returns the actual borrowed value.

* The complete FDE spans linked VAs `0x38b4e20..0x38b4f7a` (file offset
  `0x38b3e20`). Calls at `0x447ff91` and `0x44802b8` use the relative
  relocation at `0x64e94f8` for this entry.
* The load at `0x38b4e21` follows a pointer at +16. Negation overflows
  only for the high-bit-only word. That path follows the first child at
  +456 once per level, checks the count at +450, and can ascend through
  +352 using the edge at +448. A value occupies 32 bytes. The other
  path wraps the head against capacity and returns base + 40 × index + 8.
* The PC32 fields at offsets 319 and 334 select `0x646ebd8` (alloc
  btree/navigate.rs 534:47) and `0x646e380` (margin_table.rs 139:57).
  GOTPCREL fields 325 and 340 use `0x64df830` → `0x1680c10`, whose
  panic message at `0x46e992` identifies Option unwrap failure. Each
  four-byte field has addend -4. The verifier resolves each destination
  separately from comparing the unmasked bytes.

## Reconstruction and limits

`src/clearinghouse/src/margin_tiers.rs` infers an enum of ordered VecDeque
and BTreeMap storage, with one iterator over key and value references.
A direct match calling the two iterators separately produced 381 bytes.
Inlining the common iterator step gives 346 bytes in two independent object
builds. The step carries no inline attribute, because the
[comparison folds](../RE-007-node115-margin-comparison/) need the plain form.
A single codegen unit then leaves it as a call and gives 245 bytes, so this
packet now uses the 16 units of its sibling packets. Of one complete function, zero are raw-equal, one is relocation-qualified,
zero have unequal extents. 330/346 bytes agree raw and 330/330 outside the
four recorded operands. [records.json](records.json) preserves the raw difference
offsets and both hashes. [source.hex](source.hex) contains only rustc output.

The row fields follow [the existing range analysis](../RE-007-node115-margin-tree-range/).
The leading words and original type names remain unidentified. Nonzero leverage
is a valid-input premise for arithmetic consumers. The tests construct valid
Rust collections and check empty cases, wrap, offsets and pointer identity.
Construction, representation changes, panic helper bodies, exception metadata,
linked data placement and whole-component identity remain open. Next compare
the inclusive upper-bound selection in `0x38b54b0` and `0x38b5300`.

## Evidence

Change types: non-ui

Test results: Linux x86-64, Python 3.12.3, GNU binutils 2.42, rustc 1.95.0
(LLVM 22.1.2). Commands from repository root follow. The build argument vector
and source hash are recorded in records.json. No captured program was run.

Proof of change: the previous risk registry had no reader at this entry.
Both the source symbol and its unwind range now cover the complete target FDE.

Runtime logs: [offline.log](offline.log) and [records.json](records.json)
include both builds, the rejected short body, instruction change, altered
GOT displacement and missing relocation. No gate change requested.

```sh
D=research/work-items/RE-007-node115-first-tier
objdump -d -Mintel --start-address=0x38b4e20 --stop-address=0x38b4f7a artifacts/node/115/hl-node
python3 "$D/verify.py"
make fde-index
python3 -m unittest tests.test_risk_closure_115 tests.test_clearinghouse_margin_user_state_115 -v
cargo +1.95.0 test --offline --locked --manifest-path src/clearinghouse/Cargo.toml
(cd "$D" && sha256sum -c MANIFEST.sha256)
```
