# RE-002 #11388 · Empty fee-history range and child state

EVM RPC, Linux x86-64 node #115
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base ce352faced7bc5ad81f33e2ddfb26684edaa6c1f. Independent MIT probe.

## Reproduce

Run from the repository root with work/ present and the sibling
tip-overflow-exit prerequisites (Python 3.12.3, Capstone 5.0.7,
pyelftools 0.33, ar 2.42 and x86_64 Linux rustc 1.95.0).

```sh
d=research/work-items/RE-002-i11388-fee-history-drop-inlining/empty-range-state
python3 "$d/replay.py" >work/iempty
cmp work/iempty "$d/offline.log"
(cd "$d" && sha256sum -c MANIFEST.sha256)
```

## Evidence

RE-011-evm-fee-history-115 already describes the unsigned order test.
The sibling stops at 0x2a200e1. This adds a differential check of the
child arguments, empty buffer headers and cleanup state through the
common error join. [Offline log](offline.log) records original ELF VAs,
FDE headers, body hashes, branch bytes, cases and changed operands.

On positive admitted requests with successful resolution and no height
overflow, selector 4 with count 1 yields oldest = height + 1. The poll
writes five triples at future +0xc8 through +0x13f. Each has zero
capacity and length, with middle words 16,8,16,8,8. The buffer
interpretation follows the conditional releases in the same FDE.
The child at +0x140 gets context, extension handle, oldest and height.
At 0x2a201aa unsigned height below oldest skips the dereference at
0x2a201be and call at 0x2a201c9. Instead 0x2a20044 sets tag 9.
At 0x2a20579 child byte +0x2e0 becomes 1. The tag differs from 40.
Zero lengths and capacities bypass every intermediate release. Bytes
+0x2e9 through +0x2ed clear in ascending order before R15 takes the
high-bit sentinel at the join to 0x2a207fb. Subsequent percentile
cleanup and conversion are outside this comparison.

## Implementation and comparison

state.rs uses bounded count arithmetic. Two rustc --edition=2021 -O
-C overflow-checks=yes builds agree by digest. Only probes execute.
The sibling projection supplies oldest and length, whose sum minus
one recovers the nonoverflowing height. The tail tracks live operands
and byte stores with synthetic addresses. Scratch payloads are opaque,
and BPL writes retain only the live low byte. Inputs are numeric selector,
explicit height, stored tip, count, context and extension pointer value.
Output gives child bounds, error tag or lookup RSI/RDX, child byte and flags.

## Results and limitations

384/384 agree, including 32 early errors and 352 lookup entries.
Five changed instructions cause 384, 32, 32, 32 and 384 differences.
No masks or compiled identity claim. No registration or gate requested.
Zero initial count, unwind, opaque payloads and lookup internals excluded.
Next check which typed lookup results produce a storage task.
