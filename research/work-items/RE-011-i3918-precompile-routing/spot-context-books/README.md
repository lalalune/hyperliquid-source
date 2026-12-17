# RE-011 #3918 HyperEVM context and book vector for 0x0808

Component evm, Linux x86-64 node #115
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Source base 049fa39ab48b5007b901d812271534f62611fef5.

## Reproduce

From the repository root at this packet commit, use the logged tool versions,
src/evm/Cargo.lock and Python Capstone. Only independent Rust runs.

```sh
q=research/work-items/RE-011-i3918-precompile-routing/spot-context-books
bash "$q/replay.sh" >work/context.log && diff -u "$q/offline.log" work/context.log
(cd "$q" && sha256sum -c MANIFEST.sha256)
```

## Evidence

Change types: non-ui
Test results: 24 tests and 40000/40000 synthetic calls per debug and release build. Standalone fixture inclusion leaves the old slice runner unused.
Proof of change: SpotSnapshot::execute_context in src/evm/src/precompiles.rs now needs only the context address, contiguous image, calldata and gas. The previous dense entry required separately decoded books.
Runtime logs: offline.log records raw ELF VA excerpts, FDE bounds, relocations, tool versions, input stream hash and test output.

## Observations and inference

Slot 0x646e618 selects 0x38e35f0. RSI survives as R15, supplying
R12 at +0x10 and RDX at +0x28. The latter is the inferred vector
address. At 0x3c1174b it passes into RCX, then R15 at 0x3c4a9ce.
0x3c4ab09 saves it at closure+8. Both member calls receive that
closure. 0x469f472 loads the vector, bounds checks against +16,
and adds (9 * index) << 5 to data at +8. The fallback restores
the same pointer at 0x3c1184a and uses the same stride before
calling 0x38d2790. See ../spot-book-containers for side decoding.

## Comparison and limits

src/evm/tests/spot_dense.rs projects each pair from the target-derived
../spot-paired-price/vectors.py stream into nonzero-head rings and
tree leaves. Both IDs per row use the widened Python median oracle.
Null state, vector or ring data, overflowing book address and a short
vector reject the fixture. Exclusion of token 1 bypasses the missing
second book and changes 27 to 50. Missing bytes yield adapter None,
not a native panic claim. Dense metadata still requires consistent
maps and eager projection. Pair errors may short circuit before a
second member read on malformed images. No native execution, code
comparison, masks, registration or gate. Next test preflight and
invalid input before accessing state.
