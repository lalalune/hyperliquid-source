# RE-004 #3908 · Which balance words does 0x46de680 collect?

Assets, Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference f8b2d5e869. This resolves the 472-byte mismatch in
[spot amount conversion](../RE-004-node115-spot-amount-linked/) and
[collection](../RE-004-i3908-b11-spendable-freeze-and-collect/).
One assets-specific instantiation is claimed. The callers, generic array machinery
outside this extent and the already registered search are excluded.

## Observations

FDE 0xef7230 with CIE 0xca6ed8 covers VA [0x46de680,0x46de870), file
[0x46dd680,0x46dd870). The function loads two qwords from RSI, uses RDX
as the state, stores two qwords in input order through RDI and returns that
pointer. Both 0x22e516e and 0x59444a8 call it directly after selecting a state
or 0x64fd958 and copying the first 16 bytes of a 32-byte row. The former
then writes 0xd3 regardless of the result. These two callers were checked
from their enclosing FDE starts. No exhaustive caller count is claimed.

A leading word of 0x8000000000000000 selects the tree. The search uses
a key at node+8+8*i, length at +0x16a, child at +0x170+8*i, and first value
word at +0x48+24*i. The other path calls 0x45584b0 at 0x46de72b and
0x46de80c. A failed search or index at least the length gives zero.
A hit reads the qword at +8 in a 32-byte ring entry after adjusting for
head and capacity. Neither path subtracts the next word.

## Interpretation and limits

The [existing Rust layout](../RE-010-node115-system-full-balance-identity/harness/l1/src/lib.rs)
identifies the keys as token indices and the first word as total. The
[adjacent function](../RE-004-pair-available-115/) subtracts holds.
The Rust candidate is the concrete array mapping over that spot state.
The compiler emits it as core::array::try_map. Its adapter and the original
source spelling are unresolved. The target provides no evidence that the
compiler used these exact options for all functions. No whole-link,
transitive helper, caller or component identity claim.

## Reproduce

From the checkout root on Linux x86-64 with the locked dependencies cached,
GNU binutils, rustc 1.95.0, Python, pyelftools and Capstone, run

```sh
p=research/work-items/RE-004-pair-totals-115
bash "$p/replay.sh"
(cd "$p" && sha256sum -c MANIFEST.sha256)
objdump -d -Mintel --start-address=0x46de680 --stop-address=0x46de870 artifacts/node/115/hl-node
```

Only independently built tests run. The replay records versions and hashes,
builds twice per variant and checks the object records against bodies.bin
and census.json. Registration used `python3 -B "$p/census.py"` and
`make catalogue`. Generated output and scratch archives stay under work/
during replay. The three controls exercise missing keys, a wrapped ring,
repeated and reversed indices, maximum values, excessive holds and a
multi-level tree including both present and absent keys.

## Comparison

ThinLTO with three codegen units and LLVM new GVN yields a 496-byte
STT_FUNC. All 488 nonrelocation bytes agree. The only differing bytes
are the two R_X86_64_PLT32 displacements at +0xac and +0x18d, each
with addend -4. Placing both against the decoded FDE start gives
496/496 bytes, unique among 49 equal-size text FDEs. CIE and FDE
instructions agree after header placement. Neither side has an LSDA.
There are no other calls, data or vtable references in the body.

The stock build gives 472 bytes here but reproduces 0x45584b0 raw
(289/289, 15 identical candidates, bound by the calls). New GVN gives
285 bytes for that helper. Both negative bodies and relocation lists
are retained. The verifier rejects each single-byte XOR-1 change across
the two compared bodies and both one-byte destination shifts. Only the
496-byte window is registered.
