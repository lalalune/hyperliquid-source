# RE-011 #3918 HyperEVM 0x0808 dense state projection

Component evm. Linux x86-64 #115 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
Base a382b45eecf911084b423dcc11d7038d94cddc12.

## Reproduce

At the packet commit from repository root with src/evm/Cargo.lock,
Linux x86-64 and logged tool versions including Python Capstone

```sh
q=research/work-items/RE-011-i3918-precompile-routing/spot-dense-state
bash "$q/replay.sh" >/tmp/dense.log && diff -u "$q/offline.log" /tmp/dense.log
(cd "$q" && sha256sum -c MANIFEST.sha256)
```

## Evidence

Change types: non-ui
Test results: 23 EVM tests and 40000/40000 synthetic ABI comparisons per debug and release build.
Proof of change: SpotSnapshot::execute in src/evm/src/precompiles.rs replaces the four external metadata collections for this entry point with reads from a contiguous snapshot. src/evm/tests/spot_dense.rs selects the second pair entry and exercises direct and encoded calls. Changing one membership count from one to two switches encoded 27 to Invalid spot and direct 27 to local 50 even with a null membership pointer.
Runtime logs: offline.log retains FDEs, selected ELF VA ranges with raw bytes and caller relocations, fixture stream digest and offline Rust results. No target execution.

## Observations and inference

The pointer in R12 at 0x38e3874 reaches 0x3c11570 through
0x64e4e90. Relative to this outer pointer, data and counts are

| view | pointer | count | stride | fields |
|---|---|---|---|---|
| spots | 18 | 20 | 20 | token at 0 |
| tokens | 30 | 38 | 158 | singleton pointer 58 and count 60 |
| token to pair | 60 | 68 | 18 | token 8 and pair 10 |
| pairs | f0 | f8 | a0 | members 18 and 38, key 98 |

All table numbers are hexadecimal. 0x3c11669 and 0x3c11700
pass map headers at +58 and +e8. Both helpers load entries at
header+8 and check candidate indices against header+10. The key
compares at 0x3ed21ff and 0x3ed2303 use 3 times index times 8
and 5 times index shifted by 5 respectively. The first value load
is at 0x3c11694. Singleton fast paths compare the same keys.
0x3c11730 advances the state by 16 before calling 0x3c4a9b0.
0x3c4ab04 saves that inner pointer for both calls to 0x469f430.
Their member pointers differ by 32. Each reads member+24, indexes
the inner token array at +32 and dereferences only a singleton.

## Limits

oracle.rs uses the new dense fixture with the independent widened
arithmetic stream from ../spot-paired-price/vectors.py. Only the
pricing inputs vary across that stream. The Rust controls also reject
duplicate keys, truncated rows, excessive count, absent requested book
and invalid singleton pointer. These are offline policies. The adapter
eagerly projects complete dense arrays before gas checks and treats
non-singletons as unresolved. It assumes consistent metadata, valid
native hash indices and complete decoded books. No native hash probe,
panic or allocation equivalence, compiled comparison, masks or gate.
Next connect the book pointer at 0x38e3870 to snapshot book reads.
