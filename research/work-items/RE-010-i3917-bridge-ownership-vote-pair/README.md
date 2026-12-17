# RE-010 #3917: bridge event/state pair call and error ownership

- Component: bridge. Linux x86-64 hl-node #115 only.
- Target SHA-256: `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Source checkout: `7f8e5f20fa256fb0ef21f289b5d1e559870ab5ac`.
- Status: static call/ABI proof; source type names remain attributed inferences.
- Authored scope: this new packet only. No implementation or gate change.

## Missing proof and overlap

Worker 31's earlier `20016607b` already binds event variants to the enclosing
EthEventId readers. That prior branch was inspected even though its packet
was not in this checkout. The present increment follows those readers upward.

`RE-008-alt-global-votes/census.json` already compares the three tuple-reader
bodies below with a Rust `TupleVisitor<EthEventId, UniqueKeyState<UserUsd,
Validator, CValidator, ()>>`. Its comparison masks 41 relocation operands per
body. The registered value reader at `0x1908840` explicitly warns that its
body matches six addresses and its old relocation checks only establish FDE
starts. Consequently neither a source name nor that body match establishes the
actual child call binding or result ownership. No new byte-coverage credit is
claimed for those existing comparisons.

This packet proves the concrete event/value call pairs, their differing error
ABIs, and the next callers' use of the resulting pair discriminant. The shared
seed catalogue has no inferred address seeds. Existing bridge name/identifier,
MessagePack-host, unit-envelope, truncated-map and prior worker branches were
consulted; their proved paths are not repeated as new findings. Input hashes
pin the consulted source/census records and ELF/FDE readers in `inputs.json`.

## Binary observations

All addresses are original ELF VAs, with exclusive ends. Actual `.eh_frame`
FDEs delimit every decoded body. `observations.json` records FDE/LSDA addresses,
full-body hashes and direct CFG counts/hashes for 12 complete linear decodes;
complete edge lists are retained for the three selected pair bodies.
Every direct branch destination is checked as an instruction boundary. This
is not complete path coverage or exception-edge analysis.

| Pair reader (2,812 bytes each) | Event call -> reader | State call -> reader | Incoming collector |
|---|---|---|---|
| `0x1b5d960..0x1b5e45c` | `0x1b5daf8 -> 0x1b18ec0` | `0x1b5dd3e -> 0x1908840` | `0x27e84d0` |
| `0x30e64f0..0x30e6fec` | `0x30e6688 -> 0x31e8440` | `0x30e68ce -> 0x3149740` | `0x3784f10` |
| `0x4ab8bd0..0x4ab96cc` | `0x4ab8d68 -> 0x48fc5f0` | `0x4ab8fae -> 0x4b1d130` | `0x59b35f0` |

An executable-section `call rel32` census, validated by full decoding from each
containing FDE entry, finds 15 incoming event-reader calls and exactly three
incoming pair-reader calls, with no rejected byte lookalikes. These totals
exclude indirect calls and tail calls. The three selected pair callers are a
subset of the 15, not all owners of EthEventId.

### Error-result conversion

At pair `+0x180`, the output pointer is saved in RBX. The sequence-count zero
branch leaves before the event call. Otherwise the event reader receives output
`rsp+0xa0`, the same reader, and EDX=0. On return, the pair tests byte
`rsp+0xd8`: child-relative **+0x38**, rather than byte zero.

- Equal to **6**: copy child bytes 0..31 through XMM0/XMM1, skip the value
  decoder, write those bytes at pair output 0..31, set output u64 **+0x40 to 2**,
  and return through the checked epilogue. The child tag byte is not forwarded.
- Not equal to 6: retain the first 56 bytes plus the tag and trailing seven
  bytes in distinct stack slots. Overlapping dword copies preserve the same
  source byte. Count 1 leaves before the second child call.
- The state reader reuses `rsp+0xa0`. Its tag is the u64 at child **+0**.
  Equal to **2** forwards child bytes **8..39** to pair bytes 0..31 and sets
  pair u64 +0x40 to 2 through the same epilogue. Unequal leaves for the
  success-assembly block at pair +0x600.

These exact transfer instructions and destinations are asserted for all three
copies. Inactive or padding bytes have no claimed high-level value. The named
source types are consistent with the call order, but this does not resolve all
six layout-equivalent value-reader instantiations or prove generic parameters.

### Exact count and excess-element ownership

After both children succeed, pair +0x783 compares the count with **2**. Equality
passes stack `+0xf0` to `+0x238`, length **0x88**, through indirect call slot
`0x64df508`. The slot is observed, not reconstructed here. Inequality writes
byte 4 at `+0x238`, u32 2 at `+0x23c`, and u64 2 at `+0x278`, then passes the
assembled value at `+0xf0` to the per-copy cleanup dependency:
`0x1895890`, `0x301db20`, or `0x4869ef0`. These are exact call identities;
cleanup internals and effects are not claimed.

Both branches converge at +0x823, test the reader's u16 +0x22 against 0xffff,
and on the ordinary branch increment and store it before passing 0x88 bytes
from `+0x238` to the saved output. The earlier child-error route directly uses
the epilogue described above; no recursion-counter restoration is inferred on
that route. Full entry-marker/count normalization is outside this packet.

Finally each incoming collector passes its stack `+0x168` to the pair, then
loads u64 `+0x1a8` (pair-relative **+0x40**) and compares with **2**. This closes
the otherwise ambiguous producer/consumer discriminant relation across three
levels of decoder calls. Collector insertion, allocation and cleanup are open.

Preconditions for the count interpretation: valid reader, successful recursion
entry, and successfully decoded earlier elements. The existing tuple source
match supplies the count-variable attribution; the branch values and transfers
are independently asserted against #115. Counts 0 and 1 leave before a required
child; 2 and larger reach the final comparison only if both children succeed.
No arbitrary forged-result or runtime execution claim is made.

## Replay and validation

From repository root, no arguments or tracked-file writes are required:

```sh
python3 -B research/work-items/RE-010-i3917-bridge-ownership-vote-pair/replay.py
(cd research/work-items/RE-010-i3917-bridge-ownership-vote-pair && sha256sum -c MANIFEST.sha256)
```

Python 3.12.3, Capstone 5.0.7 and repository ELF/FDE readers; manual inspection
used GNU objdump 2.42 with Intel syntax and bounded VA ranges. No Rust build,
target execution, emulation, external service or new dependency is used.
`--record` explicitly regenerates the two observations files; default replay
compares them exactly. Paths derive from the script, not the original checkout.

Positive control: authenticated, unchanged #115. Results: 12 decoded functions,
18 incoming call edges, 267 exact instruction assertions, 63 independent
in-memory mutation rejections, 12 non-entry controls and one wrong-digest
control. Mutations run after authentication and cover child/cleanup targets,
stack arguments and tag offsets, error tags, branch directions, count bounds,
result stores and collector tests. `selected.tsv` keeps compact original bytes
for the canonical pair; all three copies are independently checked on replay.
No normalization masks are used in this new static proof.

One authoring attempt failed because Capstone renders the 16-bit comparison
immediate as `-1`, while objdump prints `0xffff`. The expectation was corrected
to Capstone's rendering; the instruction and asserted value were unchanged.
Exploratory searches for nonexistent `crates/` and `reconstruction/` paths
reported errors; subsequent source lookup used the actual packet harnesses.
No failed attempt is counted as passing verification.

`make doctor verify`, `make -j2 reproduce`, replay from repository root and
packet directory, manifest verification and `git diff --check` are recorded in
`verification.txt` and `offline.log`. Full suite/catalogue remain coordinator
owned. No shared registry, generated file, prior packet or existing source changed.

Pre-commit freshness: the initial background fetch succeeded and advanced
`origin/main` to `b2ebe0cd1d76501f989f9c9251794657670d54b6`; the branch
base remains the revision above. The diff to that fetched tip contains no new
bridge/#3917/global-votes/vote-trackers packet paths. A final bounded fetch
timed out after 20 seconds with no diagnostics, so newer overlap cannot be
certified. No merge, rebase, push or forced operation was performed. An unrelated
untracked `bridge-ownership-byte-seq-reader` packet appeared during this run;
it is unowned here and was neither inspected nor modified nor staged.

## Remaining gaps

This is call/result ownership evidence, not fresh Rust-to-target identity.
Unclosed dependencies include all unselected external operands, complete child
parsers, concrete generic type discrimination, the copy-slot implementation,
cleanup bodies, unwind behavior and indirect/tail callers. The 0x88-byte
success assembly is not independently reconstructed. Full BridgeRequest payload
ownership and full bridge identity remain open. Next bounded question: distinguish
the three selected state-reader instantiations from the other layout-equivalent
bodies using their quorum/value field callees and data references.
