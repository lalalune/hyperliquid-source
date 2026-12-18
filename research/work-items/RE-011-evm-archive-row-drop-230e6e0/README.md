# RE-011 #3918 | Archive row cleanup at 0x230e6e0

EVM, shared rust-core specialization. Linux x86-64 node #115
artifacts/node/115/hl-node, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Source base f9c2f9dc7a and companion RE-011-evm-node-drops-23046c0.
Partial static comparison. No gate request.

## Observations

The 555-byte ELF VA range 0x230e6e0..0x230e90b has FDE 0x10f4aa8.
The direct E8/E9 search decoded from parent FDE starts finds 18 calls
from eight parents. The 0x29f33e0 vector walks 0x3e0-byte rows.
0x26a7a70 uses 0x3e8 and passes the row at +8. The archive range poll
at 0x2a0acc0 and fee history at 0x2a1fd20 both reach this cleanup.
census.json preserves the sites, instruction bytes and parent bounds.

| Row offset | Observed release |
| --- | --- |
| +0x40 | Header payload through vtable slot +32 at 0x230e6fe |
| +0x330 | 0x23046c0 at 0x230e708 and 0x230e8cb, node body with 336-byte signed entries |
| +0x378 | 0x2315060 walks 40-byte entries via 0x2310540 |
| +0x390 | 0x2327e80 walks 288-byte entries, then the parent releases capacity times 288 |
| +0x3a8 | Minimum signed word selects the tree iterator path to 0x24812e0. The other arm splits a ring into two slices of 56-byte pairs for 0x24af750 |

On unwind, 0x230e8e3 calls 0x2312560 for the entire +0x390 vector.
0x230e8f2 calls 0x2306750 for the map. On the normal path the first
slice call at 0x230e809 has its own cleanup of the second slice at
0x230e85d. An empty ring still passes two zero lengths. The zero
capacity checks skip deallocation. The 0x2327e80 loop tests the receipt
niche at +224 before calling 0x2310540. See RE-009-i3910-archive-cleanup
and src/node115-db/archive-block/wire.rs for the system transaction and
nested map evidence. A layout-compatible vector body alone cannot
distinguish those elements from unrelated 288-byte types.

The caller 0x2de8f90..0x2de90d3 has FDE 0x11ab594. Both references
(0x2e4aa93, 0x2e4aac2) are in the wrapper at 0x2e4a980, reached from
0x2a0affa. The wrapper initializes its return slot with 2 at 0x2e4a997,
calls a vtable entry at 0x2e4aa1a and compares the result to 2.
In the destructor the 2 path returns, zero takes the vector branch,
and the error path tests the pointer at +16 before reading the vtable
at +24. A missing drop slot skips the indirect call. Zero size skips
deallocation. The vector path advances 0x3e0 bytes and calls 0x230e6e0
both normally at 0x2de9020 and on unwind at 0x2de909f.

## Implementation and comparison

roots.rs combines the node block harness from RE-011-node115-evm-block-node-176cc20
and the primitives in RE-011-evm-tx-collect-1768fe0 with an independent
BlockAndReceipts layout model. A plain Vec for the system transactions
gave 639 and 703 bytes in the exploratory eight-unit build. Entries
separates slice destruction from freeing the allocation, preserving
cleanup on unwind. It models the observed call boundary. Original type
names, the exact wrapper and unused fields remain inferences.

Two clean offline builds retain a 555-byte STT_FUNC and another 620-byte
specialization. Only the former is counted for the row. 486/555 bytes
are raw equal. All 475 bytes outside 13 PLT32 and seven GOTPCREL fields
match. Every field is four bytes with addend -4. The seven direct children
are independently bounded and hashed, with 11 site bindings. No child
is counted again. The two resume calls reach 0x63f0a50. Allocator and
panic slots 0x64df4a0 and 0x64df4c0 resolve to 0x635de30 and 0x1680cab.
The FDE program, CIE at 0x103d604 and 76 LSDA bytes at 0x20e234 agree
after resolving the CIE, PC, LSDA and personality references separately.

For the caller we model Poll<Result<Vec<BlockAndReceipts>, Failure>>
with a task ID and optional boxed payload. Their exact types are
unresolved. The default cold inlining decision left a separate Box
drop on unwind and produced 307 bytes. At threshold 80 the caller has
323 bytes, 299 raw equal, 299/299 equal outside three PLT32 and three
GOTPCREL fields, and 36 matching LSDA bytes at 0x2847d8. Both direct
row operands name the exact 555-byte symbol exported by another
codegen unit in the same build. The local 620-byte copy fails that
binding as well as the extent check. Total over both full FDEs is
785/878 raw and 774/774 outside 26 four-byte fields.

Object symbol hashes and ThinLTO suffixes can rename bijectively on
replay. The object CIE offset can move. Full text and field offsets
must remain identical. offline.log retains the extent, opcode and
missing or overlapping relocation controls.

## Reproduce

Run at repository root on Linux x86-64 with rustc 1.95.0, GNU binutils
2.42, Python 3.12.3, pyelftools 0.33 and Capstone 5.0.7. census.py
uses cargo +1.95.0 rustc --offline --release --locked -j5 in two fresh
work directories with -Csave-temps -Ccodegen-units=8, ThinLTO, opt-level
3, -Cllvm-args=-inline-cold-callsite-threshold=80, overflow checks and tikv-jemallocator 0.6.0. No captured code runs.

```sh
D=research/work-items/RE-011-evm-archive-row-drop-230e6e0
(cd "$D" && sha256sum -c MANIFEST.sha256)
python3 -B "$D/census.py" > work/row-drop.log
cmp "$D/offline.log" work/row-drop.log
python3 -B "$D/links.py"
objdump -d -Mintel --start-address=0x2de8f90 --stop-address=0x2de90d3 artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x230e6e0 --stop-address=0x230e90b artifacts/node/115/hl-node
```

Use --register only before initial registration, then make catalogue.
Remaining gaps include indirect callers, payload vtable implementations,
callee identity across compiler units, full linked layout and the EVM
denominator. Next compare the system transaction projection at 0x232dff0.
