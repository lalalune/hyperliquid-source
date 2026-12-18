# RE-002 #3929 · Wave 18 collision check on node #115

Target Linux x86-64 SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

While checking the REVM instruction tables, two Wave 18 tests failed at
`0x1427730`. Both [fail on the unchanged base](before.log)
`fd1b342de7789485993657e0d1fc6fcc4bc01365`. The sibling scan treats all
entries with two addresses as compiled ranges. Its [two conflicting files](peers.log)
have 62 references to existing ranges.

The library owner corrections reclassify 61 existing Wave 18 BufMut
implementations (6,704 bytes) from rust-alloc to vendored-crates. They
report the original ID and ownership change. The EVM RPC observation
at `0x2697220..0x26972be` lists 41 native instructions. Decoding their hex
fields produces 158 bytes with the registered target SHA-256
`df2fe73359a5ec97e79f24e98f8b094792056aea7ac027b2bd39e83a0b2d9c25`.
Neither record supplies a new compiler comparison.

The check binds each exception to the exact path and full file SHA-256,
the Wave 18 extent and current registered ID. It checks both dependency
labels for each changed owner and reconstructs the native listing for the
observation. Other ranges remain occupied. A changed export, new source
hash, changed ID, wrong dependency or different target digest restores
the conflict. The prior bodies, catalogue owners and credit are unchanged
by this check.

Run the first test file on the base to reproduce the failures. Then run
both files for the [passing replay](after.log).

```sh
python3 -B -m pytest -q --tb=short tests/test_revm_alloy_wave18_census_115.py tests/test_library_owner_corrections_115.py
```
