# RE-008 / #3926: the second QC-projector owner and its indirect callers

Component: consensus. Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `58434f45ae317595a0883baa144ce34b6163ccfe`; latest-main overlap review
began at `42a0081a4`. Final authorized fetch succeeded at `c162a4ab1`;
the intervening consensus whole-staking-proof packet covers `0x3c392f0`, `0x3c38c90`, and `0x4226090`
and does not overlap these owners. All new files belong to this packet. No gates requested.

## Question and new result

The preceding `consensus-ownership-qc-key-projectors` packet left the owner
`0x4e2bbb0` unnamed after finding its two calls to the QC key projector.
This packet resolves their control relationship, input selection and output
ownership, then follows the owner's previously unexamined indirect callers.
Latest-main README searches found only that earlier mention of this owner.
Batch 25 already reconstructs `0x4dbffc0`; its implementation receives no new
credit here. The digest-bound seed catalogue supplies no function boundaries.

**The two call sites are alternatives, not two QC checks.** Complete ordinary
CFG traversal of `0x4e2bbb0..0x4e2c157` (1,447 bytes, 317 instructions)
finds 30 structural paths to its normal return. Each invokes the key projector
exactly once. Five paths have call sequence
`0x57e8d40 -> 0x5acc370`; 25 have
`0x57e8d40 -> 0x5acc370 -> 0x5ba6950 -> 0x4dbffc0`.
These counts are structural paths, not feasible-input counts or function coverage.
Calls are opaque, normally returning edges; their exceptions are separate.
The first callee is outside this analysis: no hashing or signing is performed.

The word selectors establish the following concrete dependency:

| Input condition | QC map begins at | Extra map begins at | Word used for successor |
| --- | --- | --- | --- |
| input+0x18 equals `0x8000000000000001` | input+0x20 | absent | input+0x50 |
| input+0x18 differs, input+0xa8 equals that sentinel | input+0x18 | input+0x80 | input+0xa0 |
| both words differ from that sentinel | input+0xa8 | input+0x80 | input+0xa0 |

The first branch calls the QC projector at `0x4e2bde4`; the other two use
`0x4e2be7f`. Both pass the descriptor at stack+8 and receive the vector at
stack+0x80. `0x4e2c00f..0x4e2c039` increments the selected word, substitutes
`u64::MAX` on wrap, and writes it to output+0xb0. This is saturating successor,
including both `MAX-1 -> MAX` and `MAX -> MAX`. The exact niche sentinel must
not be conflated with the tree-map sentinel `0x8000000000000000`.

The extra map uses **104-byte input rows**. Its helper
`0x5ba6950..0x5ba6e47` (1,271 bytes, 306 instructions) copies the 20-byte
key and the first eight-byte value word into 32-byte output rows. The first
ring value pointer is row+0x18; the tree path obtains a separate value pointer.
The following tree iterations use key base node+0x378 and 80-byte value stride.
Growth passes alignment 8 and element size 32. The result at stack+0x140 is
handed to `0x4dbffc0..0x4dc00e1`, whose output begins at stack+8.
This is a distinct payload projection, not another call to the key-only helper.
The helper's complete FDE, local branches and external bindings are retained;
selected original layout instructions are in `raw.tsv`. No full Rust match
for this helper is claimed.

The normal path reaches 306 of the owner's 317 instructions. The remaining
11 form a separate cleanup tail: it frees the QC vector at stack+0x88 with
capacity from stack+0x80 multiplied by **20**, via slot `0x64df4a0`, then
resumes unwinding. This establishes which temporary that tail owns. LSDA
landing-site selection itself is not decoded here.

## Indirect ownership and coordinates

All addresses are link-time ELF VAs; exclusive FDE ends, file offsets,
FDE/CIE/LSDA coordinates and complete body hashes are in `observations.json`.
Actual `.eh_frame` records and complete instruction decoding establish extents.

The owner has no validated direct E8 incoming call in `.text`, but it has one
symbol-free ELF RELATIVE entry pointer:
`0x64eb2f0 -> 0x4e2bbb0` (the file slot holds eight zero bytes).
A complete six-byte RIP-relative indirect CALL scan finds these three uses;
each is validated by decoding its containing FDE from the start:

| Caller FDE start | Call instruction | Slot |
| --- | --- | --- |
| `0x57e7f20` | `0x57e8246` | `0x64eb2f0` |
| `0x57e82e0` | `0x57e8325` | `0x64eb2f0` |
| `0x57e8870` | `0x57e8887` | `0x64eb2f0` |

The two extra-map helpers also have direct calls from
`0x4e2a3c0..0x4e2a4dc`, in addition to the selected owner. Thus the
extra projection/build chain is shared as well. This is a bounded E8 and
FF15 census, not proof that computed calls or other pointer forms are absent.
“Summary projection” is an inferred role from the copied fields and collection
results. Original source names, input enum names and caller meanings remain open.

## Reproduce and controls

From repository root, offline on Linux with Python 3.12.3, Capstone 5.0.7,
and installed rustc 1.95.0:

```sh
P=research/work-items/RE-008-i3926-consensus-ownership-qc-summary-owner
python3 -B "$P/replay.py"
python3 -B -O "$P/replay.py"
(cd "$P" && sha256sum -c MANIFEST.sha256)
```

Default replay does not modify tracked files. It authenticates the whole target,
recomputes retained static records, checks all normal paths and builds the small
independent MIT `selector.rs` into an automatically removed directory under
ignored `work/`. Only this authored Rust test executable runs. `--record` is an
explicit authoring option for replacing this packet's snapshots.

Two Rust tests cover all three selector routes, exact sentinel neighbors,
zero/one/MAX-1/MAX rounds and ignored alternative fields. They validate the
value-level selector equations grounded in the decoded blocks; they are **not**
a differential execution of the target or a whole-function identity proof.
Four static corruption controls operate below target hashing: redirect a QC
call to its previously proven identical-body sibling (fails exact binding),
redirect an ordinary conditional branch past projection (fails the CFG sequence
property), alter a selector displacement (fails its decoded anchor), and truncate
the FDE (fails the extent check). Explicit checks also run under Python `-O`.

`offline.log` retains actual final checks. The first authoring run caught an
incorrect corruption-control offset: it edited bytes following a short branch
instead of a near-branch displacement, so the path property correctly did not
reject it. The control now changes the actual six-byte branch at `0x4e2bc64`;
its rejection reason is `normal path helper sequences`. No failure was bypassed.

`make doctor verify` passed before work; final `make verify` also passed
(9,659 existing manifests, 70,593 entries). The new packet has its own manifest
check below. Full suite/catalogue checks belong to
the coordinator. No inventory/literal interpretation or generated-file change
is made, so `make reproduce` is not applicable to this packet.

## Limits and next step

This closes a concrete QC-projector owner, its selector/data dependencies and
its three static indirect entry links. It does not reconstruct the complete
1,447-byte owner. No new exact Rust implementation bytes, denominator or gate
are claimed. An exploratory independent extra-map projector emitted 1,270 bytes
against 1,271 target bytes; equal semantics or body identity is not inferred
from the near size. Earlier collector experiments also remained unmatched.
Those transient builds remain under ignored `work/`, outside the evidence claim.

Assumptions: well-formed native input layouts; ordinary returning callees when
counting normal paths; static ELF relocation meaning. Allocator/helper behavior,
CFI/LSDA equivalence, unobserved indirect callers and whole-ELF identity remain
open. No crypto internals, target execution, live data or networking were used.
Next: recover the caller type at `0x57e82e0` and independently reproduce the
1,271-byte key-plus-word projector while preserving its tree/ring distinction.
