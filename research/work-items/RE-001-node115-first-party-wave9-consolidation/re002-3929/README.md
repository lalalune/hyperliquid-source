# RE-002 #3929 | Wave 9 registry replay

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
The packet from `7fc6a90e26f00daf0256c81456178d6b63c45e8f` predates registry
sharding in `7df172994096f32f14b0fb033baf71905e615456`. On the base in
`offline.log`, none of the inline rows had the Wave 9 prefix. The inline-only
count stopped the test before the global overlap and byte checks.

Run from the repository root on the base and again with the test patch applied.

```sh
python3 -B -m unittest tests.test_first_party_wave9_consolidation_115 -v
```

`before.log` (exit 1, checkout prefix removed) and `after.log` (exit 0) use
the same registry. The test now loads shards and checks each component, ELF
VA interval and target digest against the ordered records in ../census.json.
Each record still points back to the original bodies.bin slice and relocation
list through zero, one or two prior candidates. The separate in-memory offset
control in `offline.log` exercises a two-step chain.

The original 94 disjoint .text FDEs across 13 components have 0 raw matches.
The current 94 candidates cover the same 46,579 bytes once, with 19 raw,
75 relocation-only and 0 unmatched. All 44,235 unmasked bytes agree. Current
masks cover 259 PC32, 222 PLT32 and 105 GOTPCREL four-byte fields without
relaxation. The original unmasked corruption test remains in both runs.

Static replay of committed excerpts only. No Cargo build or packet regeneration.
The generator's separate inline-only overlap scan remains untested here.
Call destinations, data bindings, full compiler provenance and whole-node
identity remain open. Next check the surviving relocation targets against
independent placement evidence. No gate change.
