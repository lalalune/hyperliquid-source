# RE-007 #3920 · Which state changes trigger the two PDI sweeps?

Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Component `dex-registry`, base `dbfef03b41`. All addresses below are ELF VAs.

## Observation

In FDE `0x28cd7a0..0x28d8ac4`, R12 receives the state from RDX and
R15 receives the request from RSI. For the two observed tags the first
table at `0x5fc024` uses the request word minus 20. The second uses the
word at request +8. Both add a signed 32-bit displacement to the table base.

| Tag | Outer index | Inner table | State flag | State word | Call site | Sweep FDE |
|---|---|---|---|---|---|---|
| 126 | 106 | 0x5fc1ec | +0xa71 | +0xa60 | 0x28d2395 | 0x2bf9660..0x2bf990c |
| 124 | 104 | 0x5fc1fc | +0x39fd | +0x39d0 | 0x28d3393 | 0x2bf8ae0..0x2bf8d64 |

Selector 0 stores byte 1. Selector 1 stores byte 0. Selector 2 stores
byte 0 and unconditionally calls the corresponding sweep with R12 in
RDI. Selector 3 compares the unsigned word at request +16 against
`0x0ccccccccccccccc`. Below that limit it stores the word. Equality
or above branches to `0x28d6ce7`, which returns tag 0x154 with the
input word at +8. Successful arms join at `0x28d5e01` with tag 0x1a2.
The log contains both table paths and all eight arm byte strings.

## Implementation and comparison

`src/dex-registry/src/sweep.rs` projects these eight arms, exposing
the sweep call through a callback. The names Items and Pool follow
the two prior probes. Wire tags, units, helper behavior and the rest of
the caller remain unresolved. No caller byte window is claimed.

The existing [item](../RE-007-node115-dex-registry-pdi-sweep/) and
[pool](../RE-007-node115-dex-registry-pdi-sweep-pool/) probes now emit
the observed panic Location through Rust source coordinates and path
remapping. Both lower St functions retain their original unlinked bytes.
In the earlier comparison a redirect within any four-byte RELA field
could pass. The verifier now checks all 18 + 19 fields and their symbols,
including the shared apply FDE 0x2419810, two distinct Vec drops, the
43-byte unwrap message, the path and coordinates (34, 33), Debug shape
and both vtable targets, GOT pointees and the unwind PLT import.
Raw equality remains 614/684 and 573/644. Outside the 148 RELA bytes
all 1,180 bytes agree. Each in-memory redirect still passes the old
mask and fails the destination check. No placement or new window credit.
The two registry intervals each have one owner before and after the
work. No upper body is used as evidence. Dependency calls and projected
fill/apply helpers receive no body credit. Identity remains open.
A next question is how the shared apply helper consumes the two vectors.

## Evidence

Non-UI, static and offline. From the repository root run

```sh
python3 research/work-items/RE-007-node115-dex-registry-sweep-dispatch/verify.py
python3 -m unittest discover -s tests -p 'test_dex_registry_sweep_dispatch_115.py'
python3 -m unittest discover -s tests -p 'test_dex_registry_pdi_sweep*.py'
for d in src/dex-registry research/work-items/RE-007-node115-dex-registry-pdi-sweep*/probe
do
    (cd "$d" && cargo +1.95.0 test --offline --locked)
done
```

[Offline output](offline.log) records the artifact, compiler, object
hashes and raw differences. Each of two fresh Cargo target directories
builds both locked probes with Rust 1.95.0, release ThinLTO, 16 CGUs,
overflow checks and the flags printed by the verifier. The integration
suite passed 53 tests including both new tests. The probe test targets
have zero tests. The 11 focused Python tests include 12 separate
corruptions of dispatch tables, stores, calls and guards. No captured
code was executed.
