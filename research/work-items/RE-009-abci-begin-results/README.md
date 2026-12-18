# RE-009 #3923 · Paired result cleanup during ABCI begin-block

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base ea08a19031. What distinguishes the two 160-byte outcome arrays
when the same tag selects the payload in both? Register two rust-core
cleanup dependencies with exchange, following the [begin-block
inventory](../RE-010-i3919-exchange-owned-inventory/candidates.tsv).
No acceptance gate or first-party credit requested.

## Evidence

ELF VAs with exclusive ends. [census.json](census.json) has the caller
instructions, full indexed FDE bounds, source and native frames, fields,
symbols, destinations, controls and byte differences. The [projection
packet](../RE-009-abci-begin-keys/README.md) locates the same two
begin-block bodies via exchange/begin_block.rs.

| Apply block | Wrapper | Begin block | Call to 0x562f0e0 |
|---|---|---|---|
| 0x5a04e40 | 0x5483850 | 0x54b66b0 | 0x54bbb99 |
| 0x5a06600 | 0x5483f50 | 0x54a9c70 | 0x54af329 |

The parent reads vector triples at offsets 0 and 24. Both loops step by
160 and compare the first word as a u16 against 0x1a2 at +0x34 and
+0x94. Other tags call the same [status drop](../RE-009-abci-status-drop/README.md)
on the element itself. Equality passes element +8 to different routines.
Zero lengths skip the loop and zero capacities skip deallocation. During
unwind the current element is skipped. Remaining elements use the
corresponding single-item drop. If the first loop failed the second
vector is released at 0x562f25c.

| Route | Element cleanup | Payload | Record stride | Record cleanup |
|---|---|---|---:|---|
| First | 0x5b0d550 | 0x5b0c100 | 632 | 0x5b118c0 |
| Second | 0x5b0fc40 | 0x5b0ec10 | 648 | 0x5b13310 |

The stride at payload +0x38 and the multiplier at +0x4c differ.
The record helpers check optional tags at +0x30 and +0x150 versus
+0x38 and +0x160. The first vector capacity loads are at +0xb8
versus +0xc0. Both payloads then test the word at +24 by negation.
Overflow takes the tree path with calls to 0x51dcf80. The other
path accounts for two ring spans, steps by 48 and scales inner
capacities by eight for sdallocx.

## Implementation and comparison

The [probe](pair.rs) uses the niche and variant order from the
[earlier exchange results](../RE-010-i3919-exchange-begin-block-drops-wave3/README.md),
the [record layout](../RE-001-node115-foundation-drop-layouts/README.md)
and the vector and map interpretation from [wave 11](../RE-012-i3927-node-runtime-first-party-logic-wave11/README.md).
The probe models the status at the previously measured 112 bytes,
alignment 16. Its variants and the six trailing words of the error
arm stand in for unknown fields. The data arm needs a vector and a
deque or BTreeMap index at +24. The drop code cannot prove the
152-byte payload size inferred for the earlier results. A 56-byte
payload and one with 96 extra trailing bytes both reproduce the
parent and both payload drops. Keys and field names are hypotheses. Explicit Drop wrappers keep the record and payload
destructors separate and release each inner value once. An earlier
generic model inlined the element cleanup differently and produced
a 373-byte pair.

Two independent builds agree on the reports and [unplaced object
bodies](bodies.bin). The verifier follows object references from Pair
through both payloads and both record drops in the same build. It
requires the normal and unwind paths to bind the same children.

| Newly registered FDE | Raw equal | Outside fields | Fields |
|---|---:|---:|---:|
| 0x562f0e0..0x562f275 | 356/405 | 341/341 | 16 |
| 0x5b0ec10..0x5b0ee58 | 559/584 | 552/552 | 8 |

Both complete STT_FUNCs match outside four-byte PLT32 and GOTPCREL
fields with addend −4. The verifier replays observed VAs, resolves
sdallocx and panic_in_cleanup through RELATIVE slots, checks the
_Unwind_Resume import, and compares CFI and LSDA after binding the
personality to 0x5cad7b0 where present. No vtable is involved.
All single-position one-bit changes fail after binding. Only changes
in the relocation fields pass masking. Five path substitutions across
the two new bodies pass masking and fail placement. Lowering the
last status tag and widening both sides of the second record each
fail code comparison at unchanged function size.

## Limits

The equal-length sweep finds one pair and five wide payload hits.
Only the payload called from this pair is selected. The other four
are outside this lane. The narrow payload, both single-item helpers,
second vector 0x5629870 and both record destructors qualify separately
with zero new credit. The status and tree helpers remain different in
this build (337 vs 488 and 922 vs 938 bytes). The full types,
transitive helper identity, actual link layout and runtime behavior
remain open. Next test the two producers for the same tag and stride
before assigning domain names to the vectors.

## Reproduce

Linux x86-64, Python 3.12 with repository analysis dependencies,
rustc 1.95.0, LLVM 22.1.2. From the repository root, using the locked
offline allocator build from [row-lists](../RE-009-abci-row-lists/verify.py).
The verifier uses edition 2024, opt-level 3, overflow checks on, PIE,
rlib object emission, three codegen units and LLVM inline threshold
350. No probe or captured execution. Compare [offline.log](offline.log).

```sh
d=research/work-items/RE-009-abci-begin-results
rustfmt +1.95.0 --edition 2024 --check "$d/pair.rs"
taskset -c 0-3 python3 -Bu "$d/verify.py" >work/pair73fresh.log
cmp "$d/offline.log" work/pair73fresh.log
(cd "$d" && sha256sum -c MANIFEST.sha256)
objdump -d -Mintel --start-address=0x562f0e0 --stop-address=0x562f275 artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x5b0ec10 --stop-address=0x5b0ee58 artifacts/node/115/hl-node
```

On a baseline without these entries run `bash "$d/register.sh"`,
stage the packet and run `make catalogue`.
