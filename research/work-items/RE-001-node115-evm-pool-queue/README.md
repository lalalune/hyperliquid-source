# RE-001 #3929 · EVM priority queue and the two nonce sort paths

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static ELF virtual addresses with exclusive ends. Source and inventory
baseline `4e024ea5ff039784fb443dcaf78f5f0bfa735467`.

## Results

| Complete FDE | Proposed role | Raw equal | Equal outside relocation fields | Allocation |
|---|---|---:|---:|---|
| 0x42124c0..0x4212774 | Build the per-account priority queue | 671/692 | 668/668 | evm |
| 0x4376280..0x437650f | Descending nonce insertion sort | 631/655 | 631/631 | rust-core |
| 0x42ee730..0x42eee32 | Descending nonce stable quicksort | 1692/1794 | 1690/1690 | rust-core |

Two fresh builds reproduce nine selected object hashes. The three
new windows have 2994/3141 equal raw positions, 2989/2989 outside 38
four-byte compiler relocations and zero raw-equal bodies. Each is unique
among same-length FDEs by raw bytes. [records.json](records.json) includes
both body hashes, target bytes, every operand and caller, controls and
unwind records. [bodies.bin](bodies.bin) holds unlinked Rust sections.

## Observations and interpretation

Slot 0x64e6e20 reaches the queue from 0x29a6e24, 0x56021c0 and
0x5606252 in three separate callers. All pass a map at RSP+16 in RSI
and a word from RBX in RDX. The first result at RSP+0x1d8 feeds the
[64-byte heap pop and push](../RE-001-node115-heap-rows/) in that
caller. The other two result pointers are RSP+0x130. Each caller also
reaches the [counted vector replacement](../RE-001-node115-evm-pool-count/).

The queue advances a mutable ring or tree iterator at 0x42125e3.
For each 20-byte key, it skips a zero-length vector, bypasses sorting
at length one, calls the small sort at 0x4212702 for lengths 2..20,
and goes through 0x64e93c8 to 0x36fc1d0 at length 21 and above.
That entry calls 0x3e61d00, which calls quicksort through 0x64e9ff0
at four sites. The recursive call at 0x42eeb48 uses the same slot.
Short partitions jump to the small sort at 0x42ee78a. The fallback
at 0x42eedfc jumps to 0x3e61d00.

The [signed transaction model](../RE-011-alt-evm-decoders/harness/)
and [order.rs](order.rs) explain the two identical tables at 0x7cb9a0
and 0x7c9820. The u64 nonce sits at offset 128, 120, 136, 152 or 136
within each 352-byte item according to the variant. The small sort's
five signed entries at 0x7c9dd0 select four instruction boundaries
matching the compiler relocations. Both paths sort by descending nonce.
Reading the last row thus selects a lowest nonce. Stable ties retain
the last input row with that nonce. The [insertion sort key](../RE-001-node115-evm-pool-insert/)
in the earlier transaction admission path differs.

At 0x4212623 the vector length scales by 352. From the last row, the
128-bit transaction tag at +16 selects the fee at +80 for tag zero
and +96 otherwise. The unsigned comparison and subtraction at
0x4212661..0x421267e use the zero-extended input word. A smaller fee
creates None. An equal fee creates Some(0). For tags 0 and 1 the
difference is used directly. For tags 2 through 4 the two conditional
moves at 0x42126a4 and 0x42126a8 cap it at the word pair at +112.
All nonempty rows reach the heap push at 0x42126e8, including None.
This supports [an effective tip](probe.rs) ordered as an Option followed
by the address. Gas price, maximum fee, base fee and priority fee are
inferred from the matching model. Later inclusion policy, exact type
aliases and original source names remain unresolved.

## Controls and gaps

The initial local ThinLTO sort emitted 691 bytes with a direct call.
The upstream inline sort and a second instantiation in order.rs give the
observed GOT call. The existing heap growth witness makes push 517
instead of 501 bytes. These are probe choices. The original crate graph
is unknown. Changing min to max leaves the queue length unchanged and
fails at offsets 477, 480 and 483 outside relocation fields. Helper
bytes stay identical. The verifier also rejects truncation, a shifted
start and one changed bit at each byte including every displacement.

Only compiler PC32, PLT32 and GOTPCREL operands with addend −4 are
masked. Replay checks their destinations, RELATIVE slots, imports,
the quicksort.rs panic locations and data. The queue LSDA matches.
CFI agrees excluding pointers and four extra trailing DW_CFA_nop bytes
in the queue and small sort object FDEs. Quicksort needs no padding
adjustment. No operand was placed using target bytes.

The iterator 0x4505a10, push 0x4545820, inner sort 0x3e61d00 and
median 0x4360630 also qualify in this build. Two separately compiled
small sorts reach the same physical FDE and count once. The outer sort
0x36fc1d0 is 238 versus 258 bytes in this build. Its [layout comparison](../RE-002-node115-hashbrown-driftsort-layouts/)
stands separately. No additional credit for these controls, allocator
and panic internals, final link, other data or transitive callees.

## Seven provisional inventories

[members.tsv](members.tsv) replays the [pool join](../RE-001-node115-evm-pool-count/)
on the frozen catalogue above, including the four proposed glue exclusions.
The queue already belonged to EVM. This changes its open row to a
relocation-qualified comparison. Both newly identified core routines
stay outside the first-party totals.

| Component | Proposed | Raw | Reloc | Context | Miss | Open | Near | Through deps | Slots |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| bridge | 345 | 144 | 189 | 0 | 0 | 12 | 54 | 80 | 70 |
| evm | 581 | 170 | 356 | 0 | 1 | 54 | 373 | 555 | 137 |
| staking | 758 | 344 | 390 | 0 | 6 | 18 | 56 | 107 | 195 |
| dex-registry | 627 | 180 | 441 | 2 | 0 | 4 | 249 | 359 | 106 |
| l1-shared | 609 | 49 | 512 | 0 | 0 | 48 | 776 | 1008 | 145 |
| info-api | 538 | 99 | 439 | 0 | 0 | 0 | 112 | 280 | 238 |
| evm-rpc | 167 | 10 | 142 | 0 | 0 | 15 | 228 | 510 | 109 |
| Total | 3625 | 996 | 2469 | 2 | 7 | 151 | — | — | — |

Each physical start appears once. raw_group marks exact-body peers.
Context covers the two DEX shims. Miss records unequal extents. Open
means no comparison established in this join. The [original graph](../RE-001-node115-seven-component-closure/)
supplies 3511 xref rows. [extra-xrefs.tsv](extra-xrefs.tsv) supplies
114 more. Join by component and start in member order. Slots counts
incoming relocated pointers outside the GOT. See inventory.edges in
records.json for the assembled digest, table and possible vtable
references, calls and unresolved transfers.

Near counts reachable unassigned FDEs stopping at registered functions.
Through deps continues through dependencies. Both use the frozen stop
set before these registrations. The [first-hop list](outside.tsv)
therefore includes 0x4376280 as shared. These sets overlap and supply
leads only. Unresolved dispatch, ownership outside the known members,
non-FDE code and data boundaries keep all identity claims open. No gate
or total_function_windows edits. Next test whether an upstream two-key
sort reproduces the remaining 0x3de7110 admission helper.

## Replay

From repository root on Linux x86-64 with rustc 1.95.0, Python 3.12,
pyelftools 0.33, Capstone 5.0.7 and the frozen Git object. Rust 2024,
opt-level 3, overflow checks, 16 codegen units and ThinLTO. Build uses
the locked RE-011 and bridge support probes offline and stops before
linking. Neither captured programs nor the Rust probes are run.

~~~sh
p=research/work-items/RE-001-node115-evm-pool-queue
bash "$p/build.sh"
python3 -B "$p/replay_queue.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -m pytest -q tests/test_vaults_registry_i3925.py tests/test_byte_window_overlaps.py tests/test_mempool_txs_record_115.py tests/test_rust_core_p06_stable_sorts_115.py
make verify catalogue-check reproduce
~~~

Use --cache only after scanning the same target. Regenerate with
--write --register followed by make catalogue.
