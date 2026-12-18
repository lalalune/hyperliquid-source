# RE-008 #3926: physical signer lookup for execution-history members

Component consensus. Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source base `4d2ab3297675c8423348c8e175362aad92bc433a`; fetched reference
`a3b36188d87ce1d2586de20425b261b58850664f`. Independently authored MIT Rust.
Static observations and safe fixture recovery; no native execution or emulation.
No gate changes, byte-identity credit, or full producer completion claimed.

## Question and overlap

The prior map-projection packet suggested following 0x4dff980. Inspection found
that the map constructor itself already has compiler evidence in
RE-008-node115-consensus-identity-batch-25; it is not recovered again here.
RE-012-node115-gossip-stake-projection already explains logical key remapping,
but explicitly limits its signer-tree fixtures to one leaf and excludes ABI
closure. This increment supplies the missing physical search boundary for
multi-level signer trees and wrapped 112-byte rings, and connects it to the
owned execution-order comparator. It does not duplicate the weight producer.

Checked the owned crate, relevant README packets and fetched main for overlap.
The seed-candidates catalogue has no inferred reference-address seeds.
The question catalogue does not supply an execution-history lookup item.
The consensus registry includes src/node115-execution-order. No registry,
generated file, prior packet or unrelated crate changes.

## New physical observations

Coordinates are original ELF virtual addresses. check.py authenticates the entire
ELF, validates actual FDE extents, decodes from each start, validates every direct
local branch destination against decoded instruction boundaries, and exports
complete call lists with RIP-relative relocations. observations.json retains
selected original bytes, complete body hashes, FDE addresses and CFG edges.

| FDE, exclusive end | Role |
| --- | --- |
| 0x4dff980..0x4dffb62 | History payload assembly and member-projector call |
| 0x451f060..0x451f264 | Collect remapped keys, short/long sort dispatch, tree construction |
| 0x37bf830..0x37bfc8e | Source key traversal and physical signer resolution |
| 0x4554cb0..0x4554e77 | Wrapped signer-ring search |
| 0x436ebb0..0x436ec9e | Twenty-byte short insertion sort |
| 0x3595c90..0x3596341 | Adjacent equal-key coalescing and tree append |

0x4dffa40..0x4dffa89 reads the independent source key set at payload+0x30,
with root, height and count. Context is passed at 0x4dffa8e. This path does not
test membership in the independently produced weight map. The final member
descriptor is copied to result+0x20..+0x37.

At 0x37bf876 the signer descriptor is context+0xd0. Its minimum-i64 sentinel
selects the tree. Root is context+0xd8, height +0xe0. The tree search reads
u16 length at node+0x4ae and keys at node+0x3d0+20*slot. It scans keys until
query <= stored key; equality returns that internal or leaf value immediately.
A miss descends child node+0x4b0+8*edge while height remains; after the last
key it uses edge=length. No parent pointer is needed for this lookup.

The value pointer starts at node-0x50 and advances by 0x58 per comparison,
so slot zero is node+8. The twenty-byte replacement is value+0x3c, hence
node+0x44+0x58*slot. The eleven-value array ends exactly at key base +0x3d0;
the eleven-key array ends at +0x4ac, before length +0x4ae.

For rings, +0/+8/+0x10/+0x18 of the descriptor mean capacity, allocation,
head and length. 0x4554cb0 normalizes head by subtracting capacity at most
once, chooses a physical span using its first wrapped key, then searches
20-byte keys at stride 0x70. It returns found/missing in AL and a logical
index in RDX. The caller checks the index against length, adds the original
head and subtracts capacity once. The safe API requires canonical
head < capacity because this caller does not repeat normalization. This is a
fixture premise, not a classification of every noncanonical descriptor.
The value is physical row+0x18; replacement key is row+0x54..+0x67.
A miss selects the original twenty-byte key at 0x37bf89d..0x37bf8a2.
The mapped key is copied directly to output; it is never looked up again.

0x451f1d5 dispatches 2..20 collected keys to 0x436ebb0; 21 and above
takes a distinct relocation-bound long-sort helper. The short sorter uses
memcmp for twenty bytes. 0x3595e79..0x3595efa compares sixteen plus four
bytes when coalescing adjacent equals. Remapping may reorder keys or make
previously distinct keys equal, so the result sorts and deduplicates after
lookup. All imported memcmp calls are bound to slot 0x64dfb50 and its
R_X86_64_GLOB_DAT symbol. Other helper and failure-path targets are preserved
in the call records, not treated as recovered implementations.

## Rust boundary and assumptions

signer_lookup.rs provides resolve_signer_key over borrowed physical fixtures,
and short_history_signers for at most twenty already projected source keys.
The latter supplies logical keys to the existing Row64 comparison.
Tree addresses are fixture IDs in a borrowed byte map, not process pointers.

Ring keys must be strictly increasing in logical order; tree nodes must satisfy
B-tree search ordering. The implementation searches logical ring indices; it
does not promise the same comparison count as native span selection.
Tree search reads only the visited path and accepts internal hits without reading
children. It admits node counts 0..11 without claiming insertion occupancy rules.
Missing/truncated/cyclic fixture images return safe API errors; this is not a
claim about invalid native pointer behavior. A null tree root or empty ring
preserves the input without inspecting inactive fields. Member projection is
limited to twenty inputs even when a larger set would collapse below twenty.
Allocation ownership, long sort and native tree construction remain outside
the implementation. No new dependency or Cargo graph change.

## Reproduce and evidence

Run from the authorized Linux checkout root:

```sh
make doctor verify > work/worker10-followup-doctor-verify.log 2>&1
make reproduce > work/worker10-followup-reproduce.log 2>&1
bash research/work-items/RE-008-i3926-consensus-rebuild-signer-lookup/replay.sh
(cd research/work-items/RE-008-i3926-consensus-rebuild-signer-lookup && sha256sum -c MANIFEST.sha256)
```

replay.sh uses Python 3 / Capstone 5.0.7 and Rust 1.95.0, offline locked builds,
and at most two Cargo jobs. offline.log retains the focused debug/release and
Clippy results; tools.txt retains tool versions and baseline outcomes.
MANIFEST.sha256 binds this packet, authored Rust and unchanged manifest/lock.

The tests cover capacities 1..24, every valid head and length, keys before,
between and after entries, both wrapped spans, internal separator hits,
all child edges at heights 0..3, eleven leaf slots, all twenty input/output
bytes, unrelated row bytes, collisions, non-transitive remapping, empty state,
20/21 input boundaries, truncation, missing nodes and cyclic fixture paths.
Equivalent ring/tree member projections compare equal through compare_64;
changing a mapping changes comparison despite an empty weight-map input.
The static check records 89 instruction facts with 89 rejected one-byte
corruptions, 47 calls and 139 local CFG edges across six FDEs.
Instruction-byte corruption controls deliberately bypass the whole-file hash,
and must fail the selected decoded-fact check. They are pin checks, not
execution-based semantic equivalence tests.

## Results and gaps

All 21 crate tests (including seven new lookup tests) pass in debug and release;
Clippy with warnings denied passes; make doctor verify and reproduce
pass. Full suite and catalogue validation are coordinator-owned and not claimed.
No compiler-to-target byte comparison, normalization mask, native memory ABI,
allocation/drop behavior, snapshot concurrency or whole-ELF identity is claimed.
Existing logical projections remain credited to their original packets.

A controller heredoc initially failed with "no space left on device" before
any remote writes. Passing the script as the supported single-quoted ./run
argument succeeded. No target or repository check was bypassed.

Next question: bind the physical signer descriptor's mutation/ownership lifetime
to the producer snapshot; complete the >20 member sort and native allocation
closure before claiming the full 56-byte projector.

## Full history integration

The original short lookup is the unchanged first 4781 bytes of
`signer_lookup.rs` (SHA-256 `2657112924db4d21071608662fa289c6460ad233e0a6f1b975937e4e470b6a6b`). The updated source hash
also covers the appended full-length projection tested separately by
`RE-008-i3926-consensus-rebuild-full-members`. The short lookup retains its
original limit. The target observations and earlier log are unchanged.
