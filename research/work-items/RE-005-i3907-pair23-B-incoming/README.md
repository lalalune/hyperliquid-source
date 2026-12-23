# RE-005 · #3907 · Incoming callers and element dispatch on node #115

Component `serialization`, Linux x86-64, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static observations and proposed review assignments. No registry or gate change.
The question is which outside functions call the current 192 serialization
windows, and which bodies the generic decoders call through function pointers.

## Reproduce

Run from the repository root with hydrated evidence. Base
`979e2fa219541d989738686f494d3d5c00d0d557`, live replay at
`dc3762c37f1a9d3f19940c5e6920c6e19b5dfe07`. The registry and codec inventory
were unchanged between these revisions. The latter revision includes stricter
JSON parsing in byte_progress.py. The comparison function was unchanged.
The recorded environment was Darwin 25.6.0 arm64 with Python 3.12.14,
Capstone 5.0.7 and pyelftools 0.33. No node, visor, Rust probe or emulator runs.

```sh
p=research/work-items/RE-005-i3907-pair23-B-incoming
(cd "$p" && shasum -a 256 -c MANIFEST.sha256)
python3 -B "$p/replay.py"
python3 -B "$p/replay.py" --live
```

Default replay uses [the frozen selection](selection.json) and recomputes the
target evidence, [comparisons](comparisons.tsv), [observations](observations.json)
and controls. `--live` also requires the same candidates and ownership in the
current byte registry, read one shard at a time. `--record` made the initial
snapshot and rewrites these three files. [Offline output](offline.log)
includes the target digest, commands and comparison hashes. Each source is
identified by its registry ID, path, excerpt coordinates and digest. All 85
referenced files have whole-file pins.

## Evidence

All addresses are ELF VAs. End addresses are exclusive. The verifier reads
actual .eh_frame records and checks every selected extent. It scans .text for
E8/E9 rel32 and FF 15/25 RIP-relative transfers through .got RELATIVE slots,
then decodes the entire enclosing FDE from its start before counting an edge.
No potential incoming instruction was in a gap. It also lists other RELATIVE
words pointing at selected starts. This extends the
[65-window scan](../RE-005-node115-serialization-caller-frontier/) to the
[192-window coder-flow set](../RE-005-node115-serialization-codec-closure/).
The live registry agrees on those 192. The [scope review](../RE-005-node115-serialization-scope-reconciliation/)
explains why the 248-byte TcpGreeting writer 0x2cd8270 is now transport.

The 192 have **784 incoming calls** at 753 direct and 31 GOT sites, no rel32
or GOT tail jump in this search. There are 142 internal and 119 external
caller FDEs. The evidence retains three additional outer calls into the
unregistered FDEs separately from the 784, plus one task-table slot.
The seven GOT slots and three other RELATIVE words for the 192 likewise
exclude those four extra references. The foundation wrappers 0x4e452c0
and 0x4e49b80 call 0x58230c0 at 0x4e45353 and 0x4e453f5 and 0x5823bc0 at
0x4e49c13 and 0x4e49cb5 respectively.

| Set | Raw equal bodies / bytes | Relocation only / bytes | Unregistered / bytes |
|---|---:|---:|---:|
| Serialization | 192 / 101,429 | 0 | 0 |
| Outside callers | 79 / 44,608 | 36 / 20,621 | 4 / 8,006 |
| Issue addresses, including false neighbours | 26 / 24,881 | 9 / 37,082 | 6 / 8,561 |
| Element callback targets | 16 / 6,424 | 1 / 457 | 0 |
| Release helpers | 2 / 222 | 0 | 0 |
| Union, counted once | 274 / 146,507 | 45 / 57,624 | 10 / 16,567 |

The last three sets overlap the first two. All 319 coextensive registered
excerpts agree outside their recorded fields. Raw equality refers to the
current excerpts, many of which include prior placements. No claim of an
independent final link follows. The remaining ten extents have no candidate
in this snapshot. These include six issue neighbours at 0x2703230,
0x2e375a0, 0x5913430, 0x5913680, 0x59138d0 and 0x5913b20. None is a caller
in the search or a member of the 192. The TSV keeps the RE-001 owner rule
for each. Neighbourhood does not establish ownership.

### Four unregistered callers

Each registered caller retains its existing component and dependency. The
four remaining review assignments below are inferences. The verifier checks
the outer references and preserves the exception tables, call sites and
earlier [RE-001 classifications](../RE-001-node115-function-owners/).
A call into shared destructor code does not justify adding a codec.

| Caller | Review owner | Outer evidence and edge into serialization |
|---|---|---|
| 0x2b20040 | node-runtime | Task table 0x6449650 has seven code slots followed by 0x88, 0x20, 0x30. The function names node/src/evm_kvs.rs line 61 at 0x2b2078e and calls pair drop 0x2a95010 at 0x2b20f96. See [task tables](../RE-012-node115-node-runtime-vtable-closure/). |
| 0x4fad710 | node-runtime | The [replay worker](../RE-017-node115-replay-attachment-owner-handoff/) calls via 0x64ebb78 at 0x5a87a64. The attachment path calls vector drop 0x4f2f630 at 0x4fadc77. |
| 0x4faffd0 | consensus | The [commit path](../RE-008-node115-consensus-multistep-trace/) at 0x2e16114 calls via 0x64e87a8. The [pending envelope](../RE-005-i3907-serialization-call-bindings/) calls 0x4f353a0 and 0x4f2f630 at 0x4fb0374 and 0x4fb039f. Earlier RE-001 alloc attribution came from library Locations. Review the enclosing operation with consensus. |
| 0x57e82e0 | consensus | [Outgoing event](../RE-008-node115-event-sink/) conversion at 0x4eca145. The sole encoder call among these four callers is 0x57e8637 to 0x5822c50. |

### Indirect calls

The verifier uses the [existing normal-flow analysis](../RE-005-i3929-serialization-ownership-register-edges/)
with SysV volatile registers cleared across calls. It lists 106 register
or non-RIP memory calls in the 192, deferring 45 formatting calls.
For the other 61 it finds the following origins.

* 32 calls load the memcpy import through GLOB_DAT 0x64df508.
* Six use RELATIVE 0x64df4a0 to 0x635de30. Four use 0x64e4cb8 to
  0x5a8e7c0. In the two drop copies 0x2aa0ec0 and 0x4f2f630, call
  +0x5f has an LSDA cleanup landing at +0x9c. The landing region leaves
  callee-saved RBP intact through the second call at +0xf6. The second
  protected region has landing +0xfa with action 1. The two LSDA headers
  and call-site tables read identically at 0x257bac and 0x383ec8.
* 19 sites use the incoming RDX callback, 18 via R14 and one via the
  stack. At 0x5824581, `48 89 54 24 28` saves RDX. At 0x58246b4,
  `ff 54 24 28` calls through that slot. The check excludes another
  direct overlapping stack store or intervening frame movement. This
  assumes no writes through an alias to that private slot. The caller
  at 0x4e0508d supplies 0x5b56660. Both nearby RBX calls are memcpy.
  Across the 19 sites, all 22 incoming direct invocation contexts have
  one RDX address in the normal-flow model. They select 17 distinct
  element functions. `indirect.contexts` records caller, invocation,
  decoder, dispatch, callback and the address-load instructions.

The flow model follows direct branches and joins conflicting definitions.
It excludes jump-table successors, implicit alias changes and exceptional
edges outside the two explicit drop checks. The bindings describe the
observed contexts. They do not rule out further indirect callers.

## Implementation and comparison

The replay compares retained Rust and dependency excerpts, without a new
build. The baseline uses only four-byte PC32, PLT32 and GOTPCREL fields
listed by the evidence pointers in selection.json. The TSV retains all
raw unequal offsets. Separate placements below use destination minus
field VA minus four, followed by complete byte comparison **without a
mask**. These are conditional predictions using bindings from other
already placed excerpts. The selected source files and registry stay
unchanged.

| FDE | Baseline equal bytes | After placement | Source of bindings |
|---|---:|---:|---|
| 0x4e04cc0 | 449 / 457 | 457 / 457 | 0x4e05f29 in sibling 0x4e05f10 predicts reader 0x5824b60 at offsets 33 and 198 |
| 0x5824b60 | 245 / 249 | 249 / 249 | 0x582568c in vector 0x5825670 predicts length reader 0x5821250 at offset 26 |
| 0x24e8860 | 519 / 536 | 536 / 536 | Four other size passes agree on three calls and the final overflow pair |

The [EVM row](../RE-005-node115-serialization-evmkvs-decode-from-slice/)
address at 0x5821993 reaches vector 0x5825670 via 0x58219a4, then
0x4e04cc0 via 0x58257a0. This was the one relocation-only callback.
The [lower copy](../RE-012-node115-transport-evm-decode/) instead calls
0x232bd60. Substituting it in the higher copy leaves six unequal bytes.
Substituting the lower length reader 0x2cd7ac0 leaves four.

The [deque size pass](../RE-005-ser-a-deque-size/) is dependency-tagged.
The four providers are 0x24e82a0, 0x232d750, 0x2455870 and 0x2455c00.
An initial attempt to match their complete operand lists failed. Each of
the two tree passes has an extra panic pair at 0x642fbc0 and 0x64df830.
The verifier retains and checks that pair separately. All four have
the same ordered calls to 0x29360e0, 0x2788050, 0x2788050 and the
same final Location and GOT slot, 0x643b688 and 0x64df520. Applying
those predictions to the five zero fields at offsets 45, 348, 376,
526 and 532 yields the full match. The Location at 0x6440bd8 has the
same file, line and column but fails the byte comparison.

## Results and limitations

The three separate placements remove 29 differing bytes across 1,242
bytes already in the catalogue. No new window, registration, runtime
behavior or gate credit. The record includes the three wrong-copy
controls above and eight mutations of branches, stack spill, landing
pad, register definitions, opcode or mask. All fail as expected.
No direct or indirect control-flow search here establishes whole-node
reachability. Data and vtable identity, the unresolved formatter calls,
all-caller ownership review, independent linking and integrated behavior
remain open. Next trace the 45 formatting calls into the supplied
formatter vtables, keeping dynamically supplied write methods separate
from statically resolved helpers.
