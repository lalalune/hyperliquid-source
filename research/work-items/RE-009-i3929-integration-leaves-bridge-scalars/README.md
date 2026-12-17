# RE-009 #3929: Bridge2 checkpoint scalar root preimages

Component `storage` / `abci`, Linux x86-64 hl-node #115 only, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source/reference baseline `1adeb7f9141e8f00ffc700769619bc631a1c700f`.
Static observation plus conditional composition; no captured execution.

Four named Bridge2 checkpoint fields supply five ordered root leaves:

| Named field | Bridge2 offset | Raw root path | Leaf preimage |
| --- | --- | --- | --- |
| `dvpd` | `+0x1c0` | `[8,3]` | Original eight binary64 bytes, little-endian |
| `bal` | `+0x1c8` | `[8,11,0]` | Eight little-endian unsigned bytes |
| quantity phantom | no bytes read | `[8,11,1]` | Empty input, not eight zero bytes |
| `last_pruned_deposit_block_number` | `+0x1d0` | `[8,12]` | Eight little-endian unsigned bytes |
| `oaw` | `+0x1e4` | `[8,13]` | One byte (00/01 for ordinary boolean values) |

These are separate leaves, not one concatenated Bridge2 digest. In particular,
`bal`'s empty second child is initialized even at numeric zero, and the last
three bytes of the serializer's `oaw` dword load do not enter its root leaf.
`dvpd` preserves negative zero. The evidence projector accepts finite binary64;
this does not establish nonfinite checkpoint admission.

## New evidence and overlap

The existing [slot map](../RE-008-abci-hash-slots-115/README.md) and
[checkpoint join](../RE-009-node115-checkpoint-to-root-slots/README.md) establish
compact Exchange `+0xba0` as Bridge2/root slot 8. The
[Bridge2 serializer work](../RE-001-i3917-bridge2-rmp-state-serialize/README.md)
covers named serialization, while the
[quantity packet](../RE-009-node115-rmp-exchange-quantity-subtrees/README.md)
proves this quantity visitor for other Exchange fields. This packet newly joins
Bridge2's four named source fields to their ordered root children and exact leaf
preimages. Repository-wide README searches for the visitor and descriptor
addresses found no existing Bridge2 root-scalar proof. The seed catalogue has no
inferred address seeds; the original unwind-indexed FDE records supply bounds.
No registry, old packet, local format, engine code or acceptance gate changes.

## Native observations

Addresses are original ELF VAs; `native.json` binds every selected window to its
actual FDE start/end. `observations.txt` retains 953 bytes of focused disassembly,
not complete bodies. `check.py` checks 28 windows, 16 relative relocations, the
four key literals, top-level slot and selected caller edges against the ELF.

- `0x5480f01..0x5480f13` passes Exchange `+0xba0` to `0x56782b0`, whose tail
  reaches `0x5afb950`. That serializer loads the four offsets above at
  `0x5afbbb0`, `0x5afbcb4`, `0x5afbcdc`, `0x5afbcf4`. Named helpers write
  binary64, unsigned integers, and a boolean respectively. The boolean helper
  at `0x5b6bdfa` uses the low byte despite receiving a dword.
- Slot 8 descriptor `0x64a8278` relocates to visitor `0x44e7090`. Its descriptor
  array places those inputs at entries 3, 11, 12, 13. The guard at `0x44e724a`
  requires 15 entries. The selected loop advances descriptors by 16 and
  destination children by 24 bytes, stopping at `0x168` bytes. It constructs a
  sentinel child via descriptor `+0x20`, visits via `+0x18`, and stops on a
  status other than 4. These loops preserve the table ordinals.
- `dvpd` descriptor `0x648c8c8` reaches `0x1603ec0`, then relocation
  `0x64df4d0 -> 0x1419900`: an unchanged eight-byte load/store. MessagePack's
  byte swap at `0x4e38187` belongs to checkpoint encoding, not leaf encoding.
- `bal` descriptor `0x648cb10` reaches `0x46f5490`, which supplies two singleton
  children to `0x41ae280`. The first is the qword appender. The second visitor
  `0x41d6980` only checks the leaf marker and returns: it never reads the
  advanced source pointer. Its constructor thunk reaches `0x141a020`.
  Zero-count initialization and empty-input finalization are the existing
  quantity packet's contract; this packet establishes the Bridge2 caller join.
- The pruned-block descriptor directly reaches `0x14199b0`; the `oaw` descriptor
  reaches `0x1419d40`. The selected inline paths append eight and one bytes.
  Remaining capacity must be strictly greater than the width. Exact fit goes
  to the existing fallback, not the inline store.

## Reproduce and verification

From repository root, offline, with the pinned artifact:

```sh
python3 -B research/work-items/RE-009-i3929-integration-leaves-bridge-scalars/check.py
```

Python 3.12.3, pyelftools 0.33, Capstone 5.0.7 (capture only), GNU objdump 2.42,
Rust 1.95.0. Static reads only. The checker sequentially compiles an evidence
hash driver and the existing MIT `node115-abci-blake3` library under
`work/worker48/bridge-scalars`; it executes only this independently authored
reference, never the captured binary. No operand masks or transplanted code.
`project.py` also accepts a JSON object of the four **already decoded** named
fields on stdin and prints selected paths/preimages. It is not a checkpoint
parser or a new checkpoint format.

`offline-log.txt` contains the actual focused result: 32 synthetic combinations,
12 type/domain/missing-key rejections, 56 mutated-byte rejection controls,
relocation mutations, signed-zero/endian/order/phantom/padding controls, and
width-boundary models. Synthetic memory is poisoned outside selected inputs;
changing JSON key order does not change native child order. Digest values are
independent references, not observed target outputs.

`make doctor`, `make verify`, and `make reproduce` passed; verbose logs remain
under `work/worker48/`. Full suite/catalogue validation belongs to the
coordinator. These checks do not establish a whole function or ELF match.

## Remaining gaps

Composition assumes valid materialized Bridge2 storage, successful preceding
child visits/allocations, fresh children, ordinary finalization and no intervening
mutation. The other eleven Bridge2 fields, checkpoint decoding/defaults, actual
H/H+1 values, and complete checkpoint/replay/root parity remain open. The
engine's sample bridge leaf cannot be replaced by this partial target subtree
without changing its local format or pretending the missing state exists.
No full identity or gate credit is requested. Next: recover the `dvp`/`dvs`
collection root streams under Bridge2 entries 2 and 4 and bind their ordering
to the checkpoint iterators.

Main refresh limitation: `git pull --ff-only origin main` failed with
`fatal: fetch-pack: invalid index-pack output`. Precommit `timeout 120 git fetch
origin main` returned 124, as did a 15-second retry with terminal prompts
 disabled. Both fetch logs were empty. Local HEAD and `origin/main` remained
`1adeb7f9141e8f00ffc700769619bc631a1c700f`. Newer remote overlap could therefore
not be checked; the coordinator must check that before integration. No push or
rebase was attempted. An initial capture range failed its instruction-boundary
assertion; it was corrected using objdump boundaries before the recorded pass.
