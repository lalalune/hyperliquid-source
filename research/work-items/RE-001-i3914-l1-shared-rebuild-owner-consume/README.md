# RE-001 #3914: consume the canonical owner after token-ID insertion

- Component: l1-shared; token registration's name-owner removal transition.
- Target: Linux x86-64 hl-node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Reference: `d448906aa` on coordinator snapshot `refs/remotes/coordinator/w11`.
- Independent MIT Rust recovery, static observations and explicit compiler mismatch.
  No target execution, networking, catalogue edits or gate changes.

## New result and overlap

The earlier owner-name packet implements read-only lookup. The vacant-index
packet implements insertion into the separate token-ID map. Neither implements
what registration does **after** insertion: consume the canonical owner by name,
then downgrade a small tree to ring storage. This packet recovers that complete
logical operation at `0x3ce6720..0x3ce6a33` in
`src/node115-token-id/src/owner_remove.rs`, extending the existing `OwnerLookup`.

The strict downgrade boundary is the **post-removal** count `<32`. A tree with
32 entries changes representation after a successful removal but remains a tree
on a miss; a 31-entry tree changes even on a miss. Ring misses leave storage
untouched. Removal returns precisely the 20-byte owner and preserves every other
name/owner pair. The caller discards that return value.

All current byte-window shards were checked: none overlaps this 787-byte FDE.
`seed-candidates.json` contains no inferred seeds. Existing generic dependency
comparisons already cover `0x3901670` (BTreeMap::remove), `0x3dcc390` (collection
from tree iteration), and the prior packet validates `0x4558a10` (name search).
Those helpers receive no new coverage credit. A signer-handler packet mentions
the call address but supplies no owner-consumption Rust recovery. No earlier
packet, queued implementation, or source registry was modified.

## Original observations versus inference

All addresses are linked ELF virtual addresses. `replay.py` authenticates the
entire target, checks actual `.eh_frame` FDE ends, decodes complete selected
bodies and verifies internal branch targets against instruction boundaries.
`observations.asm` retains compact original instruction bytes for the removal,
two helpers and a 40-byte caller slice. `records.json` preserves body digests,
CFG edges and decoded call operands with ELF relocation resolution.

The caller in FDE `0x3c48b40..0x3c49212` first inserts the derived ID/index via
`0x3f19f10`/`0x3f1a750`, then at `0x3c49000` selects state+`0x2a8`, passes the
local TokenSpec address and calls removal at `0x3c49014`. This is the same
name-owner field used by the earlier lookup. Removal reads its key through
`0x4558a10` or the tree helper: only the String is consumed, not decimals.
“Canonical owner” is a semantic inference from this caller and the prior owner
gate; the directly observed facts are the offsets, calls and returned bytes.

The first container word is tested against the signed-minimum sentinel using
`0 - word` overflow. Tree storage calls `0x3901670`; ring storage calls
`0x4558a10`, returning immediately on a miss. A hit addresses 48-byte rows,
extracts the String and 20 owner bytes, moves the shorter neighboring side via
`0x4576aa0`, decrements length and frees the removed String. The tree branch
and successful ring branch join at `0x3ce684a`. The sentinel and unsigned
`length < 0x20` test select conversion. Tree iteration is collected through
`0x3dcc390`; capacity, pointer and length are installed into the ring with
head zero. `0x3904b80` is the tree-iterator cleanup helper. This supports
`mem::take(tree).into_iter().collect::<Vec<_>>().into()` in safe Rust.

The target's allocator calls through slot `0x64df4a0`, including the call via
rbp loaded at `0x3ce6987`, resolve by ELF RELATIVE relocation to `0x635de30`.
The cleanup tail calls `_Unwind_Resume` at `0x63f0a50`. These destinations and
helper FDE extents are recorded; their runtime implementation and unwinding
are not reconstructed by this packet.

## Implementation and comparison

The new module extends the existing enum without changing its earlier pinned
source. Like the previous lookup/insertion modules, it is compiled by path in
integration tests and the probe; it is not exported from the immutable,
earlier-packet-pinned crate root. Coordinator integration remains necessary.
The API assumes valid sorted unique ring keys and valid Rust containers, not
arbitrary native-memory records. Allocation failure is excluded.

Two fresh object builds produce identical complete removal bodies and relocation
records. The candidate is **2,977 bytes versus 787 target bytes**: one selected
full FDE, zero raw matches, zero relocation-qualified matches, one extent
mismatch. No alignment score, truncation, padding, transplant or normalization
mask is used. Both full-body hashes, all compiler body bytes and real ELF
relocations are retained. The candidate inlines substantially more tree work;
the target calls a separate remove helper. Original codegen context, helper
closure, ABI/layout identity and exception-table identity remain unresolved.
The semantic recovery is useful independently of that explicit codegen failure.

## Replay and validation

Run at repository root, no required arguments, offline:

```sh
python3 research/work-items/RE-001-i3914-l1-shared-rebuild-owner-consume/replay.py
```

It reads the target only as data, builds authored Rust twice into fresh ignored
`work/w40/consume-*` directories, compares records and runs the complete token-ID
crate suite in debug/release (18 tests per profile), with at most two build jobs.
Compiler: rustc 1.95.0 `59807616e`, LLVM 22.1.2, Linux x86-64, edition 2021,
object `opt-level=3`, other rustc defaults. Cargo is offline/locked against the
existing crate; there are no new manifests or dependencies. Analysis uses Python
3.12.3, Capstone 5.0.7 and pyelftools 0.33; GNU objdump 2.42 was the independent
initial disassembly view. `--record` authors only this new packet's records.

Three new tests exercise capacities 1..24, every head/length and removal index,
including >1,000 actually wrapped shapes. Each candidate is reconstructed with
its physical head preserved (cloning can normalize a ring). Tree tests cover
empty through 256-entry maps, all removals/misses and the 30/31/32/33 boundaries.
Exact, prefix, embedded-NUL, case and Unicode names and all 20 owner byte
positions are tested. Nine static anchor corruptions are rejected. Four freshly
compiled source mutants fail: inclusive threshold, one-too-low threshold,
skipping downgrade on misses and corruption of the last returned owner byte.
These are target-grounded authored-code tests, not captured-node execution.

`make doctor`, baseline `make verify`, `make reproduce`, no-argument replay,
packet manifest verification and `git diff --check` passed. The baseline
verified 10,599 packet manifests. Compact exact results are in `validation.txt`;
verbose logs remain under `work/w40/`. The first probe compile failed due to an
incorrect relative path; correcting that path made the same compile succeed.
The staged whitespace check then caught trailing spaces on operandless disassembly lines; the renderer was corrected and replayed. No validation failure was bypassed. Full-suite/catalogue checks remain with the
coordinator.

Next question: recover the original separate-helper codegen context for this
787-byte removal and connect it to the complete registration transition. No
full token-registration or component identity claim is made.
