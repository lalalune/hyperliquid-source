# RE-012 #3921 Info API user-role cache capacity

Linux x86-64 node #115 only, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base f7aca70e92c586c746484495600a42e0d6f33265, component info-api.

## Reproduce

From root with Python 3.12.3, binutils 2.42 and Rust 1.95.0

```sh
make fde-index
p=research/work-items/RE-001-node115-role-cache-freshness/info-api-role-capacity
python3 "$p/replay.py"
cargo +1.95.0 test --locked --offline --manifest-path src/info-api/Cargo.toml
```

Only synthetic Rust probes and tests run. Allow about 500 MiB for the
large map. offline.log retains target bytes, FDE rows, results and Cargo
summaries. No captured execution.

## Evidence

ELF VAs. Scanning .text E8 displacements found two candidates, both
confirmed in caller instruction context. At 0x2aed824 and 0x2cb8e44
ESI is 0x1e8480. Both pass the same stack result to 0x25055d0 with
the 28-byte info_handler_user_role_cache label at 0x604ebd or 0x60c27c.
0x24a5d69 preserves the argument in r14, 0x24a5dc2 passes it to the
registered hashbrown capacity helper, and 0x24a5e17 stores it at +40.

The wrapper stages a zero lock word and 64 input bytes at stack
+0xc0 and +0xc8. At 0x250597f..0x25059ce it writes those 72 bytes to
output +0x6a8, so the cache begins at +0x6b0. Both callers subsequently
copy 0x6f8 bytes from their +0xcd8 wrapper. The request at 0x2a5d30d
uses +0x6b0 as put input. At 0x24a5eb8 the count at +24 is compared
with +40. See sibling info-api-role-put for full eviction control flow.
These observations support the same capacity for both initializers.
No inference about all indirect callers or later wrapper ownership.

## Implementation and comparison

Previously src/info-api/src/role_cache.rs required an arbitrary capacity.
RoleCache::default now reserves for 2,000,000 users and limits writes
to that count independent of allocator slack. Rust's map and locking
are semantic substitutes. The native allocation layout differs.
The probe derives its limit from both target immediates. It fills the
cache, updates key zero, peeks key one, inserts one more user and
checks all 2,000,001 keys. The original passed and capacity mutations
of minus and plus one failed respectively on early and late eviction.
176 component tests passed. Base doctor reported analysis ready.
Shared verification was still running during this check.

No compiled window, masks, relocation closure or gate requested.
Next compare the full 285-byte constructor including unwind cleanup.
