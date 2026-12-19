# RE-009 #3923 · Advancing the begin-block TWAP request iterators

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base def114e978 with the [request collectors](../RE-009-abci-begin-requests/README.md)
from 451098685d. What fills the collectors' inner iterators? Two
rust-core dependencies under exchange. No gate change.

## Evidence

ELF VAs, exclusive ends. [census.json](census.json) contains incoming
calls, FDEs, frames, raw differences, symbols, relocation operands,
destinations and data checks. The [begin-block projection](../RE-009-abci-begin-keys/README.md)
identifies the callers through ABCI apply block.

| Apply | Wrapper | Begin block | Collector | Next FDE | Drain | Publish |
|---|---|---|---|---|---|---|
|0x5a06600|0x5483f50|0x54a9c70|0x5b95470|0x5ace710..0x5acec03|0x5a15290|0x593b2f0|
|0x5a04e40|0x5483850|0x54b66b0|0x5b8ec40|0x5acf840..0x5acfd33|0x5a16040|0x593a7a0|

Both collector calls at +0x1f and +0x2cd reach the indicated next
function. It consumes the front iterator at state +64 first. On
exhaustion it releases capacity times 112 and clears the pointer.
The outer iterator at +0 supplies eight-byte indices. The vector at
the captured pointer +40 is checked before indexing at stride 512.
The error temporary with tag 0x156 is dropped even on success. The
failure blocks at +0x428 and +0x456 call unwrap_failed through
0x64df6a0. A failed lookup unwinds through the error drop.

For a valid index the subobject at +392, a 12-byte timestamp, a
byte flag, the entry base, the pointer captured at +32 and an empty
vector are passed to the [TWAP drain](../RE-006-i3915-twap-due-drain/README.md).
The follow-up takes that vector, the index and the pointer at +32.
Calls recur at +0x135 and +0x379 for the drain and +0x159 and +0x39b
for the follow-up. An empty batch advances to the next index. On
outer exhaustion the iterator at +96 supplies any remaining rows.
Tag 2 indicates no row. If the follow-up unwinds the returned batch
is freed. A drain unwind releases the auxiliary vector via 0x5b0d0d0.

## Probe and controls

[advance.rs](advance.rs) models FlatMap::next on 112-byte rows.
The compiler must see an independently defined index lookup and an
event drop that can unwind to reproduce the two cold paths. In this
probe an inline lookup gave 1207 bytes with one unwrap block and a
nonthrowing event model gave 1269. The row uses a 64-bit niche here.
The earlier collector used a 32-bit flag. Those models are independent.
The complete row type, event representation, publisher meaning and
exclusive access to the two entry regions remain inferred.

Two builds reproduce a single unplaced object body. Each complete
STT_FUNC matches 1179/1267 raw and 1163/1163 outside 26 four-byte
PC32, PLT32 and GOTPCREL fields with addend -4. Each placement
replays the distinct targets, checks three RELATIVE slots and checks
the _Unwind_Resume import. CFA and LSDA match after personality
binding. No credit for a third masked hit at 0x22b40c0 outside this
lane. The verifier flips one bit per position and rejects all changes
after placement. Only field mutations pass masking. Each of four
drain and publisher substitutions per body passes masking and fails
placement. Changing the error tag or moving the publisher capture
after the registry produces an equal-length negative.

## Data and unresolved links

The verifier follows both PC32 triples into object data, including
R_X86_64_64 pointers, and checks their target counterparts. The
43-byte panic text at 0x7c95fa matches. The error Debug vtable at
0x6484140 agrees on layout, size 112 and alignment 16. The two
function pointers resolve to 0x42320d0 and 0x46ef6d0. The destructor
compares 252 vs 842 bytes and Debug compares 257 vs 58. The Location
at 0x6483e20 names l1/src/dex_registry/perp_dex.rs line 34 column 33.
The probe names run.rs line 57 column 44. The two six-byte forwarding
functions leave the 1165-byte drain and 2883-byte publisher unresolved
in this build. The event drop also differs. No transitive equivalence,
final-link or execution claim.

## Reproduce

Linux x86-64, Python 3.12 with repository dependencies, locked offline
[row-lists](../RE-009-abci-row-lists/verify.py) allocator, Rust 1.95.0,
edition 2024, opt-level 3, overflow checks on, PIE, rlib object emission,
four codegen units and LLVM inline threshold 225. Static comparison only.

```sh
d=research/work-items/RE-009-abci-begin-next
rustfmt +1.95.0 --edition 2024 --check "$d/advance.rs"
taskset -c 0-3 python3 -Bu "$d/verify.py" >work/nx73fresh.log
cmp "$d/offline.log" work/nx73fresh.log
(cd "$d" && sha256sum -c MANIFEST.sha256)
objdump -d -Mintel --start-address=0x5ace710 --stop-address=0x5acec03 artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x5acf840 --stop-address=0x5acfd33 artifacts/node/115/hl-node
```

On a baseline without these windows run `bash "$d/register.sh"`, stage
the packet and run `make catalogue`.
