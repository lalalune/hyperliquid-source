# RE-015 #3921 · Info API meta success payload

Linux x86-64 node #115, linked ELF VAs, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source and evidence baseline `919b287a3862753dd12f04ad84b687978d2d14cb`.

Which value reaches the last word of the successful 64-byte result in
`src/info-api/identity/handlers`' target? The [meta poll evidence](../RE-012-i3921-info-api-reference-placements/meta-polls/README.md)
already places calls at 0x2a544b4 and 0x2a548ac and identifies a row pointer.
The child is a standalone layout probe with four variants, a black-box
None unwrap, the identity model and tikv-jemallocator. The model substitutes
a numeric index and eight repeated XOR words. The parent Cargo manifest
does not depend on this binary. Its HTTP adapter in src/info-api/src/handler.rs
renders snapshot.perp_collateral_token without establishing its origin.

## Observations

* At 0x297b77b unsigned length below 101 selects the lookup using state
  +0x1330. Slot 0x64e6a68 resolves to 0x446af70. The named scan advances
  by 0x510 and joins the first-row path at 0x446b007. Success stores
  R12 at +8 and tag 0x1a2 at +0. The handler forwards that pointer and
  state +0x90 through 0x64e5090 to 0x2f18a60.
* All five syntactic normal paths in this 416-byte builder call 0x2ee5820
  with output at stack +8 and 0x2eed5f0 with output at stack +0x90.
  The first receives a range ending at row[+8] + 32 times row[+0x10].
  The final copies take 24 and 32 bytes respectively into payload +0 and +0x18.
* At 0x2f18b82 the load into R15 takes the qword at row +0x58.
  Slot 0x64e4ec8 calls 0x3c07600 with state +0xd8 and this word.
  On return RAX is overwritten and 0x2f18bbf stores preserved R15 at
  payload +0x38. The handler copies four 16-byte lanes with an eight-byte
  bias. The last lane at 0x297b7ea/0x297b7ef puts the word at tagged
  output +0x40. The success tag is written at 0x297b803.
* Independently, 0x3c40503 pairs row +0x58 with the 15 bytes at 0x7bbf0d
  spelling collateralToken in the [row serializer](../RE-008-clearinghouse-fields-115/README.md).

## Interpretation and limits

This binds the adapter's collateralToken candidate to the selected row's
original u64 across the [token classification call](../RE-010-node115-admission-spot-classes/README.md).
The classifier result does not select a replacement on normal return.
Assumes SysV callee saves and returning calls. Path count includes both
sides of conditional branches without testing feasibility. No unwind,
side-effect, full wire format or helper implementation claim. Next trace
the second helper's 32-byte region into the response serializer. No Rust
comparison, masks, registered windows or gate changes.

## Evidence

Change types: non-ui

Proof of change: [Offline output](offline.log) connects the previously opaque
payload to the row field across two calls. The verifier checks four actual
.eh_frame extents, decodes from their starts in Capstone x86-64 Intel mode,
checks focused instructions and relative relocations and follows builder
branches. After digest verification, in-memory mutations change the row
offset to +0x50, store to +0x30 and final lane source to +0x20 separately.
Each fails at the changed instruction.

Test results: Boat Linux AMD64, Python 3.12.3, Capstone 5.0.7, pyelftools
0.32. Run from repository root. The Rust test covers adapter formatting only.

Runtime logs: [Static replay](offline.log) and [adapter test](adapter.log).
No captured executable ran.

```sh
p=research/work-items/RE-015-node115-nested-info-api-005-proof
make doctor
make verify
python3 "$p/verify.py" > work/005.replay
cmp "$p/offline.log" work/005.replay
cargo +1.95.0 test -j2 --locked --offline --manifest-path src/info-api/Cargo.toml --target-dir work/005-target --test handler_and_variants perp_metadata_renders_the_snapshot_token_as_an_unsigned_number
(cd "$p" && sha256sum -c MANIFEST.sha256)
git diff --cached --check
```
