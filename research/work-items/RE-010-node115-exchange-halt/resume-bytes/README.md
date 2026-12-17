# RE-010 #3920 · Owned missing coin in metadata lookup

DEX registry, Linux x86-64 node #115
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 69fc6d2a5f59a135b76c8bfbcfcb921b74dc2721. The [owner](../resume-owner/)
build produced 291 bytes. The new comparison links resume_bytes.rs from
src/node115-hip3-disabled-record/comparison into the existing lookup by
changing only the owned-string construction in the generated ext crate.

## Reproduce

From the root with fresh work names, locked offline parent dependencies
and no new packages. Only independently built Rust runs.

~~~sh
q=research/work-items/RE-010-node115-exchange-halt/resume-bytes
for i in A B; do
  python3 -B "$q/check.py" resume-bytes-$i >work/bytes-$i.log || exit 1
  cmp "$q/offline.log" work/bytes-$i.log || exit 1
  for f in asset.json asset.hex; do cmp "$q/$f" "work/resume-bytes-$i/$f" || exit 1; done
done
(cd "$q" && sha256sum -c MANIFEST.sha256)
cargo +1.95.0 test --offline --locked --manifest-path src/node115-hip3-disabled-record/Cargo.toml
~~~

## Findings and registration candidate

[Log](offline.log) retains the original negative, flags, tool versions,
target bytes and the [index](../resume-index/) static oracle. The call at
0x2c4fbb9 through 0x64e69b8 reaches VA [0x421a8b0,0x421a9cc), file
offset VA minus 0x1000. The full FDE has 78 instructions. The miss at
0x421a943 checks the sign bit before zero length. Empty strings retain
pointer 1. A positive length passes only size to the allocator, then
copies into the returned allocation. Null selects (1,size) at the same
failure slot used by the signed branch with (0,size). No invalid Rust
string is constructed to exercise that branch.

The earlier clone emits the Rust shim and alignment argument. Splitting
out byte allocation and failure in a separate rlib gives the right extent.
Default weights in exploratory builds moved the epilogue ahead of the
miss. The comparison uses a cold hint and equal LLVM weights for layout,
without claiming original flags or measured frequencies.

Two builds agree on [compiler hex](asset.hex) and [body](asset.json).
Propose this first-party metadata body for registration. Raw 248/284,
placed 284/284, no masks. Nine four-byte fields use S minus field VA
minus four. Seven GOT references cover bcmp, failure twice, allocation,
memcpy and two overflow helpers. Two PC-relative references bind the
target PDI location record validated in the parent. Each displacement
mutation and three instruction mutations failed comparison. Neither
local source location data nor dependency implementations are claimed
identical. The linked Rust caller agrees with all 832 owner and 30 index
records, including refusal and overflow. Three crate tests passed.
Allocation and copy remain static oracle hooks. No full gate requested.
Next follow failure slot 0x64df498 through its two terminal branches.
