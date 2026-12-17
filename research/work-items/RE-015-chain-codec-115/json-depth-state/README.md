# RE-015 #3909 • Chain reader depth on return

Global configuration (constants), Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Working revision bb84d3134ab691e1b5bf8f2530b6a31eac42f4d5.

## Reproduce

From repository root on Linux x86-64 with Python 3.12, Capstone 5 and
rustc 1.95.0 run

```sh
q=research/work-items/RE-015-chain-codec-115/json-depth-state
bash "$q/check.sh"
(cd "$q" && sha256sum -c MANIFEST.sha256)
```

## Evidence

offline.log records both complete FDEs in ELF VAs, tables, tool versions,
source and Cargo.lock hashes, offline tests and repeat optimized probe hash.
Checkout prefix removed. No captured execution.

At 0x2674e40 and 0x467f590 the brace path checks reader+72 at entry+0xaa.
If enabled, depth at +73 is checked for zero before decrement. The store
at entry+0xbe precedes the zero branch to +0x24e (code 24, peek).
This bypasses the brace cursor commit at +0xd0 and restoration at +0x19e.
The error arm of the key table enters +0x181 and rejoins restoration
as do unit results. Quoted values bypass these budget operations.

## Implementation and comparison

The previous by-value interface lost the exhausted budget. Independent
MIT Rust read_next_chain_value in src/node115-chain-name-codec retains
both cursor and budget across reads. Only observable final depth is modeled.
The static replay checks decoded branches and applies the prior unit,
quoted and type packets' contracts for seven tokens, two offsets, both
sites and 257 depth settings. 7,196 tuples matched, including 20 zero
budget object controls where Rust declines a trap without committing.
Five corrupted expectations rejected. 22 tests passed.

No unwind, scratch storage, trap execution, compiled comparison, masks,
registration or gate claimed. Next trace the enclosing map field commit.
