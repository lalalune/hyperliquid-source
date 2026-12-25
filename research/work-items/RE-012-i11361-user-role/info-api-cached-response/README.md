# RE-012 #3921 · userRole cache result to HTTP reply

Component info-api, Linux x86-64 node #115
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 0322ece6468d8e050a4cdd7c50ffac8d6f66ef17. Independent MIT Rust.

## Reproduce

From repository root, Python 3.12.3, Capstone 5.0.7, GNU readelf 2.42,
Rust 1.95.0 with src/info-api/Cargo.lock. Only synthetic Rust runs.
The fresh-selection replay builds both profiles in work/mi24fresh.

```sh
p=research/work-items/RE-012-i11361-user-role/info-api-cached-response
python3 -B "$p/replay.py" | cmp - "$p/offline.log"
cargo +1.95.0 test --manifest-path src/info-api/Cargo.toml --offline --locked
```

## Evidence

Change types: non-ui
Test results: 208 crate tests passed. Both profiles matched 48/48 status and JSON pairs.
Runtime logs: offline.log includes ELF VA excerpts, FDE hashes, target-derived
answers and two detected writer mutations. No captured executable ran.
Proof of change: the base exposed a raw 21-byte request future and a separate
typed fresh lookup. src/info-api/src/lib.rs includes cached_role.rs to join
RoleCache::request, typed lookup and the existing JSON writer after decoding.
The synchronous snapshot handler remains separate.

The call at 0x29765a6 reaches 0x2969e50. Tag 5 suspends here. A ready
result preserves bytes 0..7 in scalar registers, 8..15 via pshufd and
16..20 via a 40-bit mask. The jump through 0x297578e stores discriminant
33 and payload at +8 in 0x2975bf2. Subtraction at 0x2f00c42 selects
entry 31, checked against the signed table displacement. Its constructor
0x2efddf0 invokes 0x2ee27b0. The replay compares against the existing
static reply interpreter on each distinct value from the independently
replayed 16-index-combination selector. It changes one byte in each
address writer in memory to check sensitivity. No normalization.

## Implementation and limitations

For each combination the probe suspends a count-60 read, checks no early
write, resumes to 61, then checks a hit at +119 seconds and refresh at
+120 to 62. These phase expectations use the count and strict time
branches at 0x296a146 and 0x296a21b under the existing cache contract.
Unused unit payload bytes are poisoned on hits and zeroed on fresh writes.
Tag 5 in storage forces lookup. Rejecting synthetic tags 6 and 255 is a
local guard. No native invalid-tag behavior is inferred.

The middle register moves were inspected statically. The differential
covers the selector and response endpoints with the Rust cache between
them. No full coroutine execution, machine-code comparison, relocation
closure, registry entry or gate requested. Next resolve how the enclosing
service selects the state guard for a suspended read.
