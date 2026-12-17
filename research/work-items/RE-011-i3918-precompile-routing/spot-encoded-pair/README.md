# RE-011 #3918 encoded 0x0808 pair lookup before reverse state

Component evm, Linux x86-64 node #115
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 7be35646811f40d7be2f2098af5ec50cbacbc84d.

## Reproduce

From the repository root at this packet revision, using the logged
tool versions and offline locked dependencies, run

```sh
q=research/work-items/RE-011-i3918-precompile-routing/spot-encoded-pair
bash "$q/replay.sh" >work/pair.log && diff -u "$q/offline.log" work/pair.log
(cd "$q" && sha256sum -c MANIFEST.sha256)
```

For before.log run bash "$q/check.sh" at base with q absolute pointing
to this packet. Only the unchanged fixture helpers from the included
test file are used. The debug assertion stops the negative run.

## Evidence

Change types: non-ui
Test results: 28 EVM tests per build plus the prior admission, callback, context, exclusion and direct miss comparisons. Standalone fixture imports can warn about unused helpers.
Proof of change: src/evm/src/precompiles.rs orders dense lookups by request type. src/evm/tests/spot_dense.rs distinguishes unavailable keys, actual misses, hits with unavailable reverse state and gas 2055 versus 2056.
Runtime logs: before.log records 24000 mismatches. offline.log records source hashes, FDEs, ELF VA bytes, relocations and both reconstructed builds with zero mismatches. No captured execution.

## Observation and implementation

At 0x38e3767 RCX receives state+16 for slot 0x64e5b38. Its
0x46aac00 resolver calls 0x46aa570 at 0x46aac29. Empty count at
argument+0xe8, singleton inequality at row+0x98 and a miss from
0x3ed2280 all reach 0x46aa709. After the 0xfc cleanup call, EAX
clears. The low-bit test sends control to 0x46aacf7 (tag 0x195)
before the spot load and reverse lookup through 0x64e5a60.
See ../spot-read-0808 for formatting. The static oracle checks the
branch targets, reciprocal quotient, tag, jump entry and literal.
It selects 4000 admitted IDs near both encoding limits across
empty, singleton and two-key maps with high-bit keys. Both entry
points lack reverse, spot, membership and book storage.

## Results and limitations

Multi-entry lookup assumes complete unique dense entries consistent
with the native index. Hash probing, cleanup internals, allocation,
compiled identity and full helper closure remain open. No masks,
registration or gate requested. Catalogue check at base exited 2
with stale shared README.md. Next examine the count at 0x46aa6e9
before reverse projection on pair hits.
