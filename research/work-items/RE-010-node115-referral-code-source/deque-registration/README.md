# RE-010 #3924 · Paired registration deque writes

Action-dispatch Linux x86-64 node #115 artifacts/node/115/hl-node SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 705c0221f29ed7be7024ce25a98ade8d84c61606 built insertion arguments
only. src/node115-referral-code/index/insert.rs now checks the normal
registration reply and applies both writes to owned snapshot storage
when both deques have spare capacity and remain deques.

## Evidence

offline.log includes ELF VA bytes and readelf FDE bounds. The calls
at 0x3c19af8 and 0x3c19b6e reach the full decoded insertion functions
[0x4548960,0x4548aa0) and [0x45479a0,0x4547aca). Each compares the
suffix count with the requested position. JAE takes the prefix move
including ties. The head decrements modulo capacity on that path.
The suffix path leaves head alone and copies toward the next slot.
Both increment length before the final store. Address writes use
104 bytes and code writes use 3 times 16. Selected wrap_copy blocks
at 0x457ae46 and 0x4579e6d confirm the strides and memmove binding.
Circular overlap semantics inferred from arguments and existing
rust-alloc comparisons for 0x457adf0 and 0x4579e10. The earlier
address-tree and code-tree logs bind the 63/64 transition at 0x3ccb8d6
and 0x3cc9e7d. See vacant-rows for the argument stores and padding.

## Reproduce from root

Python 3.12.3, readelf, Capstone and rustc versions in offline.log.
Existing Cargo.lock. Sibling helpers use rustc --edition=2021 -O.

~~~sh
p=research/work-items/RE-010-node115-referral-code-source
for k in deque-registration vacant-rows code-tree address-tree address-index code-index volume-tree volume-deque; do python3 "$p/$k/replay.py" | diff - "$p/$k/offline.log"; done
cargo test --locked --offline --manifest-path src/node115-referral-code/Cargo.toml --quiet
sha256sum -c "$p/address-index/MANIFEST.sha256"
sha256sum -c "$p/deque-registration/MANIFEST.sha256"
~~~

## Results and limitations

1,411/1,411 paired writes matched independent flat insertion and rotation
of both arrays, both headers and both string copies. Synthetic inputs
cover every spare length, head and position through capacity nine,
then 63 rows with selected heads and all positions. Address and code
positions run in opposite directions. The 260/260 cases at length 64
verify an explicit unsupported exit without mutation. 33 instruction
mutations rejected. 15 tests passed including repeat registration,
taken code, missing capacity, truncated second buffer, allocation
collision and empty code. Seven prior logs reproduced before refreshing
the live index.rs digest.

Allocation IDs denote separate buffers. Assumes sorted valid key storage,
a supplied reward row and fresh copy IDs. Padding follows vacant-rows.
Preflight errors are snapshot diagnostics. No captured execution,
tree conversions on rejection, growth, panic, allocator, full helper
closure, byte identity, masks or gate claimed. No new registry entry.
Next resolve growth via 0x64eaca0 and 0x64eac30 for full deques.
