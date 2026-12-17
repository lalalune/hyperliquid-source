# RE-007 #3916 risk — full-width live rows and borrowed dispatch

Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
at base b2b0124faa50aea8e6abeaed2a7fc3ebe6457624.

## Reproduce

From repository root with GNU patch, Capstone 5.0.7 and versions in
results.txt. Use fresh output directories. Historical replay requires
the Git object for 32fc0823a48cc10beaaee218bdd9114e7215bc4d.

```bash
set -eo pipefail
p=research/work-items/RE-007-node115-nested-key-iterator-source
for x in borrowed-dispatch borrowed-dispatch dispatch-link dispatch-drain deferred-growth; do
    bash "$p/$x/replay.sh" "work/$x-$RANDOM" | diff - "$p/$x/results.txt"
done
bash "$p/inline-walk/build.sh" work/borrow-walk | diff - "$p/inline-walk/results.txt"
cargo test --offline --locked --manifest-path src/node115-oracle-nested-keys/Cargo.toml
```

## Evidence

Change types: non-ui

Proof of change: The crate formerly stored an eight-byte projection.
Only a scratch patch restored the live-map layout for dispatch-link.
State now has ordered fields and live values of thirteen words, retaining
the 104-byte tree stride and 112-byte ring pair. Lookup reads word zero.
The other words have unknown meaning. The Rust probe fills them with
the key. The callback API now takes a borrowed address and separate
key. The batch drops before the first pop. Its addresses are borrowed
directly, whereas the target copies 20 bytes to stack before calling
at 0x5a1668b. Pointer identity and retention are outside the contract.

Runtime logs: results.txt includes eight JSON lines with compiler hex,
ELF VA, FDE size and digest, source digest (SHA-256 of sorted JSON
of generated Rust input hashes), raw and placed results. The comparison
patch extends ../dispatch-link/compare.py with ../deferred-growth/trace.py.
Only root.rs is appended to the crate for code generation. The opaque
visitor is never linked. Placement uses the recorded field offset,
type, symbol and destination, subtracting field VA and four from
the PLT32 destination or GOTPCREL slot. No masks. See ../dispatch-drain
for full target bodies and ../deferred-growth for allocator edges.

Test results: Two builds agreed. Four first-party placements at
0x5a164d0 + i*0x640 are 1588 bytes each, down from 1652. Each misses
the complete 1594-byte target extent. The four alloc helpers repeated
2244/2244 placed bytes, one raw match and three relocation-only matches.
Every single-position low-bit mutation rejected helper equality.
At each caller, 112 normal traces including growth requests, visits and
heap order agreed, reaching 308/358 compiled instruction starts.
Changing +0x499 from 112 to 104 diverged in every caller.
Five failed growth requests per caller matched through the error hook
including prior visits, queue and deferred headers and saved payload.
Logs digest Python repr of those tuples. Three crate tests passed.

The old dispatch-link replay pins its original dispatch.rs and retains
the prior mismatch. The drain, growth and inline-walk replays update
only input and executable hashes after replay. No captured code ran.

## Limits

No new registration or gate. The compiler still emits Rust deallocation
with alignment eight at synthetic slot 0x7000000. The target uses zero
flags at 0x64df4a0. Allocation endpoints, visitors and memcmp use hooks.
Unwind, multi-level trees and full caller identity remain open.
Next compare the deallocator ABI under ThinLTO with a sized-free adapter.
