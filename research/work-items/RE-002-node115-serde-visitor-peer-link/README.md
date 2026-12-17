# RE-002 · Serde visitor placements from a separate helper

Target Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

Can a non-default error helper in a deserializer identify the expected
type for an unresolved default visitor? [The comparison](linked-comparison.json)
records one prediction per visitor with an unambiguous set of helper
references. Of the 5,825 methods left by the [sibling](../RE-002-node115-serde-visitor-link/)
and [table](../RE-002-node115-serde-visitor-runs/) replays, 391 have a candidate
and 75 have competing assignments. They yield 316 single predictions.

| Result | Full functions | Bytes | Differing bytes |
|---|---:|---:|---:|
| Equal after placement | 160 | 19,505 | 0 |
| Same 160 before placement | 160 | 19,505 | 3,003 |
| Rejected placements | 156 | 17,842 | 376 |

Only the first group is present in the [linked archive](linked-code.bin).
These are 143 existing default and 17 existing layout records. They add no
new range. All 800 single-field controls with a destination displaced by
eight bytes fail. The negative results remain in the report with the
proposed bindings, predicted digest, observed digest and differing offsets.

## Evidence and limits

The saved ThinLTO source records and five relocation roles are checked
against all three locked Rust harnesses during the build replay. Neither
the harnesses nor the captured node are run. The node contributes frame
boundaries, outside references, source-qualified helper identities, the
format template and ELF data. Every visitor is excluded as a witness,
including the anchors from earlier replays. The decoded edges and source
addresses determine a single proposal before comparison with any of the
measured functions. No relocation masks or copies of target operands
are used to generate the archive.

1. Find callers of at least two distinct visitor defaults. Only decoded
   five-byte direct calls and jumps from other FDEs count.
2. Find a separate direct destination of the same caller with an 80–512
   byte FDE. Decode its instructions and require a single RIP-relative
   Expected table address, a single Display thunk address and a direct
   branch to one authenticated message-pack error constructor. The table
   must have a zero drop pointer, zero size, unit alignment and a formatter
   resolving to a printable description. The thunk has the complete
   16-byte forwarding body. The other two bindings come from the existing
   verified Unexpected formatter GOT slot and unique error template.
3. Withhold competing assignments. Apply each signed PC-relative
   relocation using the input object's offset and addend. Compare all bytes
   across the complete unwind extent. Record every failure.

The hypothesis came from exploratory reference searches on this same
binary. Multiple types can occur in one caller. All 124 predictions whose
largest caller referenced 14–16 distinct defaults matched. Only 36 of
192 predictions with two to six defaults matched. This is a description
of the outcome, with no claim that density establishes identity on another
build. Exact bytes here do not determine all source types, version choices,
other methods or whole-node equivalence.

## Replay

From the repository root with Rust 1.95.0 and a populated offline Cargo
cache, GNU objdump and Capstone 5.0.7, run the following commands. Omitting
`--build-dir` replays from the retained object sections alone. The input
archives, harness locks and source licenses are in the linked censuses and
the [Serde license](SERDE-LICENSE-MIT) accompanies this packet.

```sh
p=research/work-items/RE-002-node115-serde-visitor-peer-link
python3 -B "$p/rebuild.py" --build-dir work/visitors-build
(cd "$p" && sha256sum -c MANIFEST.sha256)
```
