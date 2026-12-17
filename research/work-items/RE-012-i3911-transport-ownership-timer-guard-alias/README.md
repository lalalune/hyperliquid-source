# RE-012 #3911: body timer cleanup aliases and guard suppression

Component: transport. Linux x86-64 hl-node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference checkout: `a44c394f0b245d43f0b2144d24e92320411e14d7`.
Fetched main: `a3b36188d` (full revision in validation.txt).
Static observations plus ownership interpretation; no implementation or gate claim.
All authored changes are confined to this new packet.

## Question resolved

Do the nested drop calls after inline body-timer cleanup repeat that cleanup?
The frame-read packet establishes the overall poll and the RE-002
`node115-tokio-tcp-deadline-drops-link` packet matches the two helper bodies.
Neither supplies this composed caller-state/alias proof. The previous
`transport-ownership-codec-unwind` packet concerns later wire/decoded buffers.
This packet resolves a different relationship in the unmatched poll: both
wrappers address the same timer and shared-reference fields, but the poll
changes their state guards before invoking them. Their presence in the call
graph therefore does not imply another release.

Before choosing this scope, inspected those packets, gossip-nv-reader, the
transport mapped inventory, byte catalogue and seed catalogue, and the fetched
main diff. Newer main contained no additional frame-poll ownership packet.
The seed catalogue has no inferred reference-address seeds. No seed or symbol
label is used as a function boundary.

## Binary observations

Coordinates are original ELF VAs. Three FDEs are checked:
`[0x5ab4390,0x5ab5b4d)`, `[0x5a462f0,0x5a4637d)` and
`[0x5a466a0,0x5a46724)`. Code file offsets are VA minus 0x1000;
LSDA uses the verified identity mapping of `.gcc_except_table`.
Full FDE instruction decoding supplies boundaries; only selected windows are
saved in observations.json. Disassembly is Capstone x86-64 Intel syntax;
focused GNU objdump inspection independently informed the observations.

The outer operation base is frame+0x88; its inner operation base is frame+0xe8.
Setup/resume instructions at 0x5ab447f, 0x5ab477e, 0x5ab509a and
0x5ab5117..0x5ab51b8 establish the bases and their stack saves.
The checker composes decoded operands to obtain this alias map:

| Field | Outer helper 0x5a462f0 | Inner helper 0x5a466a0 | Frame offset |
| --- | --- | --- | --- |
| Outer state gate | +0x1a8 | — | +0x230 |
| Inner state gate | +0x1a2 | +0x142 | +0x22a |
| Shared reference pointer field | +0xf0 | +0x90 | +0x178 |
| Timer passed to 0x5a52490 | +0xf8 | +0x98 | +0x180 |

Both outer gates must equal 3; the inner gate must equal 3. Each failing gate
branches straight to a call-free, memory-write-free return epilogue. At pending
0x5ab5846 and 0x5ab5850 write 3 through pointers to +0x22a and +0x230.
Normal completion writes word 0x100 at +0x229, thus byte +0x22a becomes 1,
and separately writes 1 at +0x230 before calling the outer helper at 0x5ab5531.
That call consequently skips cleanup regardless of the other fields.

The inline completion path at 0x5ab5439..0x5ab547f first decrements the shared
allocation referenced by +0x178, selecting its zero-count callback by +0x170.
RELATIVE slots 0x64dfdc8 and 0x64dfdb8 bind to 0x5ce8da0 and 0x5ce86d0.
It then calls 0x5a52490 on +0x180. These coordinates coincide with both wrappers.
This identifies fields and calls, not an implementation of either callback.

| Call | LSDA half-open interval | Cleanup landing pad |
| --- | --- | --- |
| 0x5ab5457, 0x5ab546d (zero-count callbacks) | 0x5ab5457..0x5ab5473 | 0x5ab5a4c |
| 0x5ab547a (timer cleanup) | 0x5ab547a..0x5ab547f | 0x5ab5a65 |
| 0x5ab5531 (outer wrapper) | 0x5ab552c..0x5ab5536 | 0x5ab5a91 |

The first pad explicitly calls 0x5a52490 on +0x180 at 0x5ab5a56,
then converges via 0x5ab5ac7 on 0x5ab5af4. The second pad skips that
explicit timer call, converging via 0x5ab5a99. At the common continuation,
the word store 0x200 at +0x229 writes +0x22a=2 before inner-wrapper call
0x5ab5b00. The byte store through the saved +0x230 pointer writes 2 before
outer-wrapper call 0x5ab5b0c. Both wrappers therefore return without repeating
the shared-reference or timer cleanup, before the wire-buffer cleanup begins
at 0x5ab5b28. If the outer-wrapper call itself unwinds, its LSDA edge goes
directly toward wire cleanup at 0x5ab5a91; the nested wrappers are not retried.

Ownership interpretation: the state stores prevent repeating the already
attempted body-timer destruction. This is a composition result across three
FDEs, not newly matched helper bytes or a whole-poll identity result.

## Replay and controls

From the repository root, with the authenticated artifact, Python, Capstone
and pyelftools installed:

```sh
p=research/work-items/RE-012-i3911-transport-ownership-timer-guard-alias
python3 -B "$p/check.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

The checker reuses the existing MIT LSDA parser at
`research/work-items/RE-002-node115-elf-relro-lsda/census.py` and its FDE support.
Tool versions and dependency hashes are in validation.txt. `--record` refreshes
only this packet's compact observations; ordinary replay compares fresh output.
The eight controls bypass the digest/saved-record gates and separately change
the unwind inner state, unwind outer state, outer guard offset, inner guard
value, timer offset, normal outer state, cleanup CFG branch and timer call
target. Each is rejected by structural checks. Boundary checks require exact
FDE extents, complete linear instruction decoding, aligned evidence windows,
and each selected call fully contained in exactly one LSDA interval.

## Results and remaining gaps

Three FDEs inspected, seven composed field offsets, four LSDA call edges,
two guard-miss return paths and eight rejected mutations. These are the
explicit bounded proof counts, not function-coverage or identity percentages.
No machine code execution/emulation, Rust build, copied inferred source,
normalized comparison or operand mask. `make doctor verify`, `make reproduce`,
focused replay, manifest and whitespace checks passed as recorded in
validation.txt. Full suite/catalogue validation remains with the coordinator.
An exploratory script initially unpacked a five-field LSDA row into four
variables; corrected to use its first four fields before producing evidence.
An initial seed-path glob was absent; inspection used the actual catalogue.
Neither failed exploratory command is treated as validation success.

The claim assumes the observed setup/resume path and valid future states;
it does not prove all entry paths or arbitrary invalid-state behavior.
No transitive callback, allocator, scheduler, dynamic error-drop or complete
poll closure is claimed. The next question is to preserve these exact alias
and state transitions in an independently compiled complete poll candidate,
including the remaining dynamic error and timer-construction unwind paths.
