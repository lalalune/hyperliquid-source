# RE-001 · Which serializer does the bare JSON line writer call?

Linux x86-64 node #115, issue #3906. Reference `artifacts/node/115/hl-node`
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `7fc43b933f9f4a71e389f6d057558af1a8da10b5`. Static reference reads.
The only executables exercised here are independent local builds.

The [earlier placements](../RE-001-node115-alt-line-writer-placements/)
leave a call at +79 open in each of three 388-byte functions. The
[original line probe](../RE-012-node115-json-line-writer/) supplies the same
test type to all three. Its compiled implementation of `put` fits **30** of
93 functions that size. A fit alone cannot identify the record.

| Caller site | Writer | Call at +78 | Serializer | Independent evidence |
| --- | --- | --- | --- | --- |
| 0x2d24b1a | 0x25f4be0 | 0x25f4c2e | 0x28b5950 | [catch-up record](../RE-009-node115-abci-quorum-line/) |
| 0x4e3a15c | 0x50e6fe0 | 0x50e702e | 0x537d7b0 | [live quorum](../RE-008-abci-digest-quorum-log-115/) |
| 0x595ab43 | 0x50e2f80 | 0x50e2fce | 0x4d6d740 | [replica schema](../RE-017-node115-replica-json-schema/) |

## Separating the two quorum copies

[placements.py](placements.py) takes the record type and the +79 relocation
from the object. It selects the destinations before the final call check.
The original addresses are known from previous research. This is a
reproducible cross-check on the same release.

* Both quorum sites pass the digest at +0 and height at +32. JSON visits
  `height` first and `d` second. Two of 94 functions fit the same 281 bytes
  outside actual object relocations. Swapping those destinations would
  still satisfy the masked comparison.
* Excluding all three measured writers, group the other instances by the
  previously inferred drop destination. Each group has exactly one
  323-byte serializer for `height`, `abci_digest`, `exchange_abci_hash`.
  Use its height literal address and the first two field calls together.
  Writer 0x25f19b0 leads to 0x28b5780 and helpers 0x25a0120 and 0x2599420.
  Writer 0x50e5fc0 leads to 0x537d5e0 and helpers 0x5077210 and 0x5073b20.
  Each signature selects one copy. This inherits the earlier locality
  heuristic for drop placement.
* The replica has fields at +0, +88 and +128. Only one of 124 complete
  functions fits the 326-byte serializer. The [crash-height drain](../RE-012-node115-crash-height-drain-match/)
  calls it independently at 0x5a8b29a. The absence of a response produces
  `"resps":null`. The other forms carry a hash or a list of groups.

The direct-call census covers E8/E9 instructions with complete decodes in
indexed text FDEs. There are seven incoming calls to these six functions.
Indirect transfers and functions without FDEs are outside the census.
Reapplying the ten previous fields to each new Rust object reproduces
the original partial placement byte for byte. The registry retains the
same writer IDs, source locations, hashes and single four-byte masks.
Raw matches remain 385, 385 and 384 respectively. All three reach 388/388
when the verified destination is placed.

## Seven serializer comparisons

| Start | Function | Bytes | Raw equal | Fixed equal | Operands |
| --- | --- | ---: | ---: | ---: | ---: |
| 0x28b5950 | Catch-up quorum | 281 | 253 | 253 | 7 |
| 0x537d7b0 | Live quorum | 281 | 255 | 253 | 7 |
| 0x4d6d740 | Replica | 326 | 295 | 290 | 9 |
| 0x4d6d170 | Response variant | 736 | 689 | 676 | 15 |
| 0x502d0d0 | Full groups, serde_core collect_seq | 824 | 787 | 776 | 12 |
| 0x59227c0 | Error or success | 472 | 422 | 416 | 14 |
| 0x4d8e0a0 | Structured success | 2,600 | 2,279 | 2,232 | 92 |
| Total | | 5,520 | 4,980 | 4,896 | 156 |

Zero raw-equal, seven relocation-qualified, zero unmatched. All 4,896
fixed bytes agree. The [old same-size candidate](../RE-002-i3929-harness-same-extent-wave2/)
for 0x28b5950 still fails at +58, +72 and +106. Its source, comparison
and hashes remain available. Only its unmatched registry row is superseded.
The [shard](../../byte-windows/foundation-line-serializer-targets.json)
attributes the quorum to ABCI, the replica to node runtime, and per-action
results to action dispatch. The 824-byte generic belongs to vendored crates.
These selected intervals change no component gate or denominator.

[records.rs](records.rs) is a typed Rust projection. [compiler.py](compiler.py)
extends disposable Serde and serde_json copies using the existing
[query probe](../RE-008-i3926-query-writers/) and its locked tuple workspace.
A map-entry boundary preserves the numeric and digest calls together.
The integer helpers keep their tables and arithmetic. A private method
uses the ordinary newtype variant body with compiler fences isolating
the tag and payload writes. These constraints reproduce reloads. They
emit no machine fences here and imply no original atomic operations.

[verify_lines.py](verify_lines.py) follows both typed Rust roots in each
link. It checks whole object symbols, the linked bytes, actual relocation
types, explicit destinations from [roles.py](roles.py), data and imports,
and FDEs including call sites. Trailing CFI padding can differ.
The [success dispatch](../RE-017-node115-replica-success-dispatch/) has
15 signed table edges and the result and success types reference 17
descriptors. Check both strings, their lengths and the index for each.
A total of 71 function placements span 30,977 bytes and 727 operands.
Shared support functions receive no new registrations.

Seven direct destinations remain outside that comparison. The two
reserve instances, file write, flush, timestamp, signed-action field
and nested order status have different extents in this build. The
[report](records.json) lists both sizes. The action fixture uses opaque
strings, finite example quantities and supplied bytes. There is no
inference of transaction semantics, crypto operations, actual filesystem
failure behavior or uniqueness of the source types.

## Offline replay

From the repository root with the project Python dependencies, Cargo's
locked crates cached and rustc 1.95.0 available, run

```sh
p=research/work-items/RE-001-i3906-line-serializer-targets
export CARGO_NET_OFFLINE=true
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/audit.py"
python3 -B -m unittest discover -s tests -p test_line_serializer_targets_115.py
python3 -B -u "$p/build.py" --repeat
```

The audit replays the archived sections and direct calls. The full build
checks [inputs](inputs.sha256), recreates the objects, follows the linked
symbols and compares both files with the archive. Use `--write` to regenerate
the two evidence files. [offline.log](offline.log) is stdout from two clean
builds with `--repeat --write`. The first banner comes from the reused
query verifier. Cargo reports an existing chrono cfg warning on stderr.

[check.rs](check.rs) compares 266 quorum lines and 60 replica lines to the
[quorum library](../../../src/node115-digest-reference-handoff/quorum-line/)
and [replica library](../../../src/node115-replica-response-json/).
It supplies explicit expected bytes for response variants outside the library.
The 18 outcome examples cover all 15 success tags and the error path. It
also checks optional client IDs and 5,287 output limits on selected JSON
bodies before the line feed. Standard and specialized builds agree on
871,288 output bytes. The standard height entry spans 396 bytes against
492 and the response spans 769 against 736. A second control changes
`d` to `x`. Its 281-byte function is identical, but the literal check rejects it.
