# RE-005 #3912: withdraw placed wave-1 operands below the partition boundary

Target: Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Component: action-wire. Base: `ea35af179f`. Coordinates: ELF virtual addresses.
Owned partition: FDE start strictly below `0x43055b0`.

## Evidence

Change types: non-ui

Proof of change: 74 registered windows (100,206 bytes) pointed to
`RE-010-i3912-action-wire-relocations-wave1/placed.bin`. That packet's
`rebuild.py`, lines 260–271, zeros selected source fields and writes
`tva + addend - (start + offset)` into them with `struct.pack_into`.
The inputs come from target witness operands and target ELF anchors.
This violates rule (g) even when the prediction excludes the current target
function. The output is not an untouched independently linked Rust body.
The registry entries are withdrawn, without substituting earlier candidates
whose operand provenance and destinations would require separate review.

Test results: `verify.py` statically checks the captured digest, all 74 exact
FDE extents, source and target body hashes, original comparison offsets and
placement counts. All 879 placed four-byte operands equal the target fields.
This equality diagnoses the placement; it earns no reconstruction credit.
The offline unittest rejects a rehashed operand mutation, a shortened extent,
the excluded partition boundary and an empty placement claim.

Runtime logs: `offline.log` records two deterministic audit replays and the
five offline tests. No captured binary is executed. No new Rust body or window
is registered, so two-build reproduction is not claimed or applicable to this
withdrawal. Every future replacement still requires two independent Rust
builds, kind and destination checks, and mutation controls.

## Scope and limits

`records.json` preserves the ids, original source references, body hashes,
exact extents and placed field specifications. Original packets, sources,
artifacts and negative results remain unchanged. Other placed-source families
and all upper-partition windows are outside this bounded correction. No gate
is changed. This removes unsupported identity credit; it adds no matched bytes
and does not establish a component denominator or whole-ELF equivalence.

Next reconstruction target: independently compile Agent type hash at
`0x14cef90..0x14cf1c1` from the signer-entry Rust source and validate every
callee before registering an unmodified compiler excerpt.

## Reproduce

From the repository root with Python 3.12:

```sh
python3 -B research/work-items/RE-005-node115-wire-low-wave1-withdrawal/verify.py
python3 -B -m unittest discover -s tests -p test_action_wire_low_wave1_withdrawal_115.py -v
```

The base registry is recoverable with `git show ea35af179f:research/byte-windows/fp-action-wire.json`.
Select only rows below the boundary with the exact source path above. The
verifier permits a later independent rebuild to restore an id, but rejects
restoring that id with this placed source.

The legacy wave-1 test formerly required successful placement from the live
registry. Withdrawing Agent's window makes that operation fail with the exact
missing-span diagnostic. Its live test now requires that rejection; its three
historical archive checks remain intact. This is the minimal test adjustment
needed to retire the unsupported credit, not a reconstruction of wave-1 bytes.

## Interrupted-run recovery, 2026-12-18

Rebased the original correction onto main `f402f7d9a6`, preserving the
interrupted 519-file working tree in a local stash and ignored backup. Only
the 74 lower-partition placed-source windows were removed. The fresh
`recovery.log` retains nine passing targeted tests, artifact/manifest
verification and inventory reproduction. The full `make test` invocation
selected 3,487 files and remained running at this snapshot; no full-suite
success is claimed. No Rust build or new byte match is claimed.
