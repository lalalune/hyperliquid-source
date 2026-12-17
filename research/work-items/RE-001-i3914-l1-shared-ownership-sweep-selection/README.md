# RE-001 #3914: caller-owned sweep selection

- Component: `l1-shared`, cross-cutting exchange caller ownership.
- Target: Linux x86-64 hl-node #115, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Inspected source/reference revision: `1adeb7f9141e8f00ffc700769619bc631a1c700f`.
- Status: static instruction/FDE/relocation observations; logical selection
  interpretation conditional on opaque helper results. No gate request.
- Files authored only in this packet. No implementation or registry changes.

## Missing proof resolved

The existing `RE-001-node115-agent-erase-source/agent-sweep` packet explicitly
leaves the owner selection at `0x2a8ccc0` and its maintenance condition open.
Its Rust sweep accepts a caller-supplied owner set. This packet identifies the
previously unreported selection callback `0x24e5f90` and its decisive branch
contract: the set is **not merely the current bucket**, and a key is not removed
solely because its bucket is selected.

For each 96-byte input row, the callback loads a 20-byte key at `+0x48`.
It loads the little-endian final eight bytes of that key at `+0x54`, computes
that unsigned integer modulo 40, and compares it with the caller's **old**
counter. A different bucket goes directly to the append block `0x24e60c0`.
For a matching bucket, it calls `0x2c32960` with tags 0, 1, 2, 3, 4 in that
order, stopping at the first nonzero result and appending the key. If all five
return zero, it calls `0x4716880` on exchange `+0x3c58`; nonzero appends, zero
skips to `0x24e613f`. The append copies all 20 key bytes. Both routes advance
by `0x60`; the input-end comparison bounds traversal.

Thus the bounded keep predicate is:

```
key_tail_le_u64 % 40 != old_counter
    || H(exchange, 0, key) != 0
    || H(exchange, 1, key) != 0
    || H(exchange, 2, key) != 0
    || H(exchange, 3, key) != 0
    || H(exchange, 4, key) != 0
    || lookup(exchange + 0x3c58, key) != 0
```

`H` is an opaque numeric result, **not an established boolean account-exists
predicate**. The existing gate-callee packet shows arithmetic inside this
callee; this work does not assign a financial/account meaning to its tags.
The catalogue identifies `0x4716880` as an IndexMap get dependency window in
`foundation` (`node115-w13-mono-4716880`), not new first-party code here.

## Caller ownership and ordering

All addresses are ELF VAs; `records.json` gives section-derived file offsets,
full-body hashes, and four actual `.eh_frame` FDE extents. The large outer FDE
is authenticated in full but only its selected block is interpreted.

| FDE | Role and proven connection |
| --- | --- |
| `0x2bdf8f0..0x2beafa1` | Outer exchange work; pending cleanup at `0x2be3ecd`, selector call at `0x2be4066`, sweep at `0x2be4149` |
| `0x2a8ccc0..0x2a8d335` | Set construction; packages old-counter pointer and exchange pointer; calls `0x29f97e0` at `0x2a8cd71` |
| `0x29f97e0..0x29f9b67` | Collection/split machinery; its sequential leaf constructs a 96-byte row span and calls `0x24e5f90` at `0x29f988e` |
| `0x24e5f90..0x24e61af` | Selection leaf; normal keep/drop branch closure recovered here, including short-circuit order |

The outer caller supplies exchange `+0x968` as the collection source and
exchange `+0x3af0` as the tracker. Before selection, it saves the old counter
from `+0x4230` to `[rsp+0x300]`, stores
`min(old_counter + 1, U64_MAX) % 40` back, then passes the saved counter's
address. For example 39 selects bucket 39 while storing 0. At `U64_MAX`, the
stored counter becomes 15 while the old value selects no possible bucket:
all keys survive this callback. This is a corruption/out-of-domain boundary
observation, not a claim such a counter occurs in valid state.

Pending cleanup is before the optional branch. The caller twice passes
`edx=10, ecx=0` to slot `0x64e1270 -> 0x162a160`, selects a fallback for zero
or signed packed-date results `<= 0xf64019`, then calls the hour helper via
`0x64e0f58 -> 0x1567ad0`. Equality of the returned low bytes at `0x2be3fef`
bypasses selection and the sweep (`je 0x2be4243`). Inequality enters them.
It compares hour bytes, not complete dates or elapsed-hour counts. Existing
calendar-hour evidence identifies the helper's normal result as seconds / 3600;
full date adjustment, fallback contents, and provenance of both clock inputs
are outside this packet. The sweep and pending-cleanup call slots resolve to
`0x3be7fc0` and `0x3be8660` respectively through symbol-zero type-8 relocations.

## Replay and checks

Run from the assigned repository root (static only):

```sh
python3 -B research/work-items/RE-001-i3914-l1-shared-ownership-sweep-selection/check.py
(cd research/work-items/RE-001-i3914-l1-shared-ownership-sweep-selection && sha256sum -c MANIFEST.sha256)
```

Python, Capstone 5.0.7, pyelftools, and GNU readelf are required. `check.py`
authenticates the entire target, uses ELF section mappings, decodes complete
FDE bodies, independently checks FDE bounds through `readelf --debug-dump=frames`,
checks 64 reviewed instruction contracts and six relocation-resolved call
sites, and walks the decoded selection CFG with all 128 abstract combinations
of bucket equality and helper outcomes. It verifies both terminal selection
and exact short-circuit call count. Helper results are symbolic inputs; this
is static CFG analysis, not target execution or emulation.

8,242 deterministic values compare the observed unsigned reciprocal formula
with `% 40`, including 0..4000, powers of two, U64_MAX-near values and seeded
random values. The same values check saturating increment then remainder.
64 one-byte instruction mutations must fail semantic checks with the global
hash bypassed, and eight shifted/truncated FDE boundary controls must fail.
`observations.asm` retains compact original bytes/disassembly; `records.json`
is the replay contract, and `offline.log` is actual output. `--write` regenerates
the records only after all assertions succeed. No normalization masks, Rust
comparison, code-byte transplantation, or byte-equivalence credit.

`make doctor verify` passed (9,654 preexisting packet manifests, 70,560 entries);
`make reproduce` passed for both retained artifact inventories. Verbose output
is in ignored `work/worker39-{doctor-verify,reproduce}.log`; concise results and
tool versions are in `validation.txt`. Full suite/catalogue checks remain with
the coordinator as assigned.

## Overlap check and remaining gaps

Read the closure/mapped-inventory packets, agent erase and sweep packets,
IndexMap-small-reserve link, gate-callee and calendar-hour evidence. The seed
catalogue has zero items at the inspected revision. The mapped inventory
already includes `0x2a8ccc0`, but does not explain this callback predicate;
the byte catalogue has no window starting at the four FDEs above. This work
adds a caller-selection proof, not credit for remapping four whole functions.

The initial `git pull --ff-only origin main` eventually exited 1 with
`fatal: fetch-pack: invalid index-pack output`. A separate
`timeout 45 git fetch origin main` exited 124 with an empty log.
Latest-main overlap could therefore not be certified; the precise inspected
revision above is retained and no successful refresh is claimed.

Assumptions: valid contiguous rows, successful allocation, normal helper
returns. Parallel split/join correctness, input collection field identity,
H's five business meanings, other callers/indirect xrefs, complete maintenance
clock semantics, allocator/unwind behavior, and whole-component identity remain
open. Next trace the five result contracts at `0x2c32960` to establish exactly
which zero-valued owner states are eligible for removal. No completion gate
is changed.
