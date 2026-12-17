# RE-009 #3929 — #115 restored replay boundary

Storage, ABCI and vote serialization. Linux x86-64 node #115 only, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `b7afab26968638c5f50e58fd5f8796fe725a398a`. MIT. All addresses are ELF VAs.

The [post-root study](../RE-017-abci-post-root-115/README.md) located the restart
comparison. The [row walk](../RE-009-node115-restart-validation-row-walk/README.md)
left the source of the validators' shared 32 bytes implicit. This packet joins
the comparison, a fresh height load, the vote serializer and both validator
inputs. It tests the join across process exit with a recorded synthetic replay.

## Observations

[anchors.txt](anchors.txt) lists instructions checked along selected CFG paths.
The verifier reads the actual PC-relative FDE starts, ranges and CIE references
at the indexed addresses, decodes eight complete extents with Capstone x86-64
Intel syntax and resolves six R_X86_64_RELATIVE entries. Slot operands in the
listing give resolved slot VAs. No compiled-byte comparison or masks.

* On matching TLS at 0x59ed8f0, RBP becomes capture[2] + 0x450. The call at
  0x59ed94a passes this to 0x5484670. Its output starts at caller RSP+0x10.
  The callee saves the early height at output +0x38. The result of the
  0x452aab0 call goes to +0x40 and the separate 0x64e7820 result to +0x60.
  The latter also supplies the 32-byte input to the former. The selected
  nonzero-mode wrapper route takes 0x452aae9 and 0x452ab46 to reach 0x452ac61.
* Caller loads at 0x59ed98a and 0x59ed999 therefore cover output +0x40..+0x5f.
  Two byte-wise equalities against saved +0x30..+0x4f must yield mask 0xffff.
  Failure branches to 0x59edb38 before message construction.
* Success reloads [[RBP]+0x28] at 0x59eda02..0x59eda0a. It does **not** use
  output +0x38. The caller reloads the matched saved bytes and stages them
  immediately after this qword. Call 0x59eda31 targets 0x38d2920, whose
  serializer call targets 0x41d4610. The result at RSP+0xe0 is copied to
  RSP+0x10. The two calls below receive the same mode byte in EDI.

| Call | Target | Saved pointer/count offsets | RCX |
|---|---|---|---|
| 0x59eda66 | 0x1506e40 | +8, +0x10 | RSP+0x10 copy |
| 0x59eda86 | 0x1507680 | +0x20, +0x28 | RSP+0xe0 original |

Each tests AL for zero. A first zero skips the second call. Either zero
reaches 0x59edbc6. Both failure diagnostics reach UD2 at 0x59edbf0 if they
return. Normal traversal assumes returning calls, valid disjoint buffers and
stable saved bytes. The Rust projection returns a stop reason for inspection.

## Interpretation and offline experiment

Using the [L1 composition](../RE-008-l1-hash-input-115/README.md) and
[vote preimage](../RE-005-node115-vote-digest-preimage/README.md), the
comparison is against L = BLAKE3(BLAKE3(serialized span) || raw reduction root).
Both validation groups then consume BLAKE3(MessagePack([fresh height, lower-case
0x-prefixed hex L])). Substituting the raw root fails before the height read.
A changed height after equality changes the message. This tests operand choice
without claiming the native state changes between loads.

[join.rs](join.rs) uses the existing ABCI engine, checkpoint bundle, discovery
and vote digest implementation. It reuses the leaf and height-only span vectors
from src/node115-abci/tests/checkpoint_execution.rs. The first process restores
9999/500, applies an empty block, records the periodic handoff and span, and
saves a new bundle. Fresh processes load 10000/501, recapture both digests and
exercise the restart boundary. Python msgpack and blake3 independently check
the serialized bytes, queue record, both hashes and two validator messages.
The controls flip one bit at each of the 32 digest positions separately and
one in the stored span. The intact record passes again after restoration.

The 40-byte queue projection supplies a fixture height and saved hash only.
No native queue-to-restart allocation identity or persistence layout is proven.
The bundle is reconstruction-specific, the leaf is supplied and the span is
a minimal test encoding. No captured chain block or complete snapshot was
identified in the focused fixtures. Validator callbacks model returned bytes
only. Signature checks, quorum aggregation, alternate TLS paths, unwind and
the complete state-to-tree projection remain open. No captured program ran.
Next trace the decoder to saved +0x30 and establish its persisted provenance.
No registerable byte window or gate change.

## Evidence

- Change types: non-ui
- Proof of change: Selected restart caller now connects linked checkpoint equality to both validation messages and short-circuits three failures.
- Test results: From repository root on Boat Linux AMD64 run the commands below. The verifier builds the existing locked ABCI crate offline with two jobs and compiles the packet with rustc 1.95.0 edition 2024. The integration reviewer owns the full suite.
- Runtime logs: [Raw offline output](offline.log) includes exact digests, FDEs and controls.

```sh
make doctor
make verify
p=research/work-items/RE-009-node115-join-state-replay-proof
python3 -B "$p/verify.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```
