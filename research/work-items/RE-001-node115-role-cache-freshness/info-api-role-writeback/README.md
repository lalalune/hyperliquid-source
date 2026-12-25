# RE-012 #3921 Info API user-role refresh and writeback

Linux x86-64 node #115 only, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base c1ec5b0a8405a7fec6d0f1750dba96b6731d0757. Component info-api.

## Observations

All addresses are ELF VAs. offline.log includes indexed FDE bounds,
selected decoded bytes (.text file offset VA minus 4096), and the
four dispatch offsets at .rodata VA 0x5fff70. The request at 0x2969e50
saves a 20-byte key at +0x4c and takes a clock at +0x60 before peek.
The result starts at stack +0xe8. Tag 5 at +0xfc bypasses other fields
and starts count zero. Hits consume count at +0xe8, packed clock at
+0xf0, and overlapping 16 and 8 byte loads at +0xfc and +0x109.
See sibling info-api-time-carry for the expiry branch.

At 0x2969fba poll tag 5 returns pending and saves state 3. Its dispatch
entry points to 0x2969faa, which reloads the outstanding future. Other
results are saved for both update and return. The frame at stack +8
passed at 0x296a0bc contains pointers to cache context, key, fresh
role, captured time, carried count and operation metadata. In 0x29cd450
the zero flag branch forwards this frame as RSI at 0x29cd4ca.
At 0x2a5d109 the callee loads the first five pointers in that order.

On the path reaching 0x2a5d328 the cache is context +0x6b0, RDX
points to key at stack +0x20 and RCX to value at +0x38. INC followed
by CMOVNE keeps all ones on wrap. The clock stores start at +0x40,
the overlapping role stores at +0x4c and +0x59. The callee 0x24a5e80
copies three 16-byte chunks to a new entry at 0x24a60f1 or exchanges
them on replacement at 0x24a6015. Key storage starts at entry +0x40.
The request copies the role after normal update return at 0x296a0c1.

## Implementation and comparison

Previously admission and refreshed were separate helpers. In
src/info-api/src/role_cache.rs user_role now connects peek, admission,
suspension, refresh and update using supplied operations. RoleRecord
represents only the defined 41-byte prefix. No assumption about the
other seven bytes, inactive enum payloads, or native Rust ABI. A valid
ready lookup excludes tag 5. Poll::Pending models that branch.

From the repo root on Linux x86-64 with versions recorded in offline.log
and src/info-api/Cargo.lock run

```sh
make fde-index
d=research/work-items/RE-001-node115-role-cache-freshness
python3 "$d/info-api-time-carry/replay.py"
python3 "$d/info-api-role-writeback/replay.py"
cargo test --offline --locked --manifest-path src/info-api/Cargo.toml
```

Only local Rust runs. Static projection uses synthetic opaque byte
patterns, the extracted store offsets and sentinel, plus a fixed
01:02:00.000000042 request so expiry equality occurs at 01:00:00.000000042.
Each row compares poll count, response, and update key and prefix
(or zero output area for reuse). Two pending polls precede each ready
refresh. All 2160 rows matched, 525 reused and 1635 updated. Mutating
miss tag, saturation and payload rejected 450, 50 and 1635 rows
respectively. The time replay remained identical. tests.log records
174 passing crate tests including refresh followed by reuse.

Base make verify passed including 15638 manifests. Shared catalogue-check
failed at tools/byte_progress.py:189 (overlapping/out-of-bounds relocation)
and a separate run at :390 (comparison evidence must be hash-pinned).
No registry changes. No native execution, compiled comparison, masks,
registration or gate claim. Locking, eviction, instrumented dispatch,
unwinding and backing ledger are outside this projection. Next trace the
peek operation from cache entry to optional record, including whether
a hit changes recency.
