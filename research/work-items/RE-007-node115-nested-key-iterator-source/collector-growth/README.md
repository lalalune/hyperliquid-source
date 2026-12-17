# RE-007 #3916 filtered vector movement

Risk, Linux x86-64 #115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 353505fc6bf05dea6be42ff0c8ed7430da5ce36d compared collector bodies
and tested the Rust harness in isolation. This checks actual data flow from
each nested walker through moving growth. No registry or gate change.

## Reproduce

From project root on Linux x86-64, with work/ present and the tool versions
in results.txt, run twice with pipefail enabled

```sh
d=research/work-items/RE-007-node115-nested-key-iterator-source/collector-growth
bash "$d/replay.sh" | diff - "$d/results.txt"
cargo test --offline --locked --manifest-path src/node115-oracle-nested-keys/Cargo.toml
```

The probe builds the dependency-free Rust crate directly with rustc -O.
Only independent host code runs. The offline interpreter reads ELF bytes.
The packet uses the assigned crate's filtered_keys and a C-layout projection
to ensure 32-byte rows with keys at +24. Padding is excluded.

## Evidence

Change types: non-ui
Test results: Two optimized builds produced identical logs. Three crate
tests passed. Both collector entries matched all 36 Rust vectors each,
including length, capacity, every address and every key, in order.
Proof of change: At ELF VAs 0x5b90730 and 0x5b918f0, a miss returned
(0,8,0). The first hit allocated 128 bytes and copied the advanced 288-byte
cursor once. The caller's cursor stayed at that snapshot. The loop called
0x5963a10 at lengths 4,8,16,32 when another row existed. That function
called 0x5963650 which requested 256,512,1024,2048 bytes respectively
through slot 0x64df588. A fresh allocation each time and poisoning of old
storage exercise the reload at 0x5b90822 and its sibling.
Runtime logs: results.txt records full .eh_frame bounded bodies in hex,
RELATIVE bindings, and per-case SHA-256 of the stripped Rust output line
after exact comparison. Each fixture has two wrapped outer groups and a
supplement, alternating selected and rejected keys. The first two groups
each supply floor(n/3) hits. Both changed upper-store offsets fail first
at n=2 and both changed reload registers fail first at n=5. Previous
length controls pass. No instruction masks.

## Limits

Synthetic malloc, memcpy and moving realloc hooks implement successful
contracts only. See ../filtered-vector for import and caller placement.
No claim of allocator, exception, native ABI or whole-function identity
from this comparison. Next check allocation failure propagation and which
call sites have cleanup landing pads.
