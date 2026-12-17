# RE-007 #3916 risk — deferred queue growth and failure handoff

Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
at base 05bea1417e3c3309b2a4946678e66f2752ce0ee3.

## Reproduce

From repository root with two fresh directories and tool versions in results.txt

```bash
set -eo pipefail
q=research/work-items/RE-007-node115-nested-key-iterator-source/deferred-growth
for n in 1 2; do bash "$q/replay.sh" work/growth$n | diff - "$q/results.txt"; done
cargo test --locked --offline --manifest-path src/node115-oracle-nested-keys/Cargo.toml
```

## Evidence

Change types: non-ui

Proof of change: ../dispatch-drain replaced growth with a Python operation.
Here the first filtered visit redirects slot 0x64e5c18 to its ELF RELATIVE
destination for the remainder of each run. All four ELF VA callers starting
at 0x5a164d0 with step 0x640 call through that slot at +0x535. The actual
0x43bbc60 doubles capacity with minimum four, passes alignment eight and
stride 40 and calls 0x43bd550 at +0x35. The successful allocation updates
the pointer then capacity. Failed requests reach slot 0x64df498 with
alignment and requested bytes. The comparison reads the deferred header
via the saved register at the allocator boundary and checks it again at
error handoff, along with the old payload and current queue header.

Runtime logs: results.txt records both complete FDEs in hex, slot bindings,
source hashes, growth count histograms from zero through five and SHA-256
over each matched Rust trace plus space, request list and newline. Failure
rows contain requests, deferred header, queue header and old payload digest.
Caller FDE bytes and Rust probe are in ../dispatch-drain. No masks.

Test results: two builds agreed. All 112 cases per caller matched the Rust
probe including heap order after moving storage and poisoning old buffers.
For n=34 mode 8 each of five null injections per caller reached the error
boundary, including the 2560-byte request after the final pop. Changing
the stride immediate at 0x43bbc8e to 32 requested 128 instead of 160 in
all four. Three crate tests passed.

Successful allocator behavior, null returns and visitors are synthetic.
No capture executed. No allocator internals, unwind or failure recovery
claim, new window or gate. Next compare compiled row movement while
keeping these two growth functions in the differential.
