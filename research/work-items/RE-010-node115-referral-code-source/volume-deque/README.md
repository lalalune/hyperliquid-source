# RE-010 #3924 · RegisterReferrer wrapped volume rows

Component action-dispatch, Linux x86-64 node #115, artifacts/node/115/hl-node
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base ced92c0aa2dce5839e9fed1404abf9e51eec2fcf. MIT independent Rust.
Before this change the registration API required a precomputed logical
asset map. register_snapshot accepts a user lookup and relocated allocations
and drives the same rejection and mutation code directly from physical rows.

## Evidence

Parent verify.py authenticates the full core FDE [0x3c193d0,0x3c1a24b)
and lookup, including xrefs. offline.log retains ELF VA [0x3c19460,0x3c1962e)
(.text file offset VA minus 4096). The call at 0x3c1946e selects the
user. Null jumps directly to 0xa9. Negation overflow of the +0xa0 word
selects tree storage. Otherwise +0xb8 is the live count. For nonempty
valid deques +0xb0 is the head and +0xa8 the allocation. At 0x3c194f4
unsigned length above capacity minus head leaves a second prefix span.
At equality the first span ends exactly at capacity. The iterator swaps
spans at 0x3c1959f, steps by 56, skips the key and reads only +8.
Carry takes the diagnostic call then saturates on return. Unsigned totals
at least 0xf4240 reach the next gate. Names and valid layout invariants
are inferred. Malformed snapshot errors are local checks.

## Reproduce

From repo root with Python 3.12.3, Capstone 5.0.7 and rustc 1.95.0
(59807616e), default locked Cargo test profile and standalone optimized
probe built by replay.py. Only reconstructed Rust runs.

```sh
d=research/work-items/RE-010-node115-referral-code-source/volume-deque
python3 "$d/replay.py" | diff - "$d/offline.log"
cargo test --offline --locked --manifest-path src/node115-referral-code/Cargo.toml
sha256sum -c "$d/MANIFEST.sha256"
```

## Results and limitations

1,938/1,938 valid head/count tuples at capacities 1 through 17 agree
with an independent two-span calculation using decoded stride and value
offset. 18/18 operand changes rejected. tests.log (checkout prefix removed)
covers six tests including threshold, stale slots, overflow, lookup ordering,
duplicate registration and incomplete snapshots. No native execution,
compiled identity, relocation masks, new window or gate requested. Lookup
is supplied, writes remain logical and diagnostics are excluded. The lookup
already has dependency record node115-w20-vendored-deps-4716f00.
Next resolve the tree sentinel and internal separator values.
