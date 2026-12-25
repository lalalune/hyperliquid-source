# RE-001 #3906 · Vec collection for the 176-byte record promotion

Foundation, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 16a103c42a. Can the collector called from
[0x23a1f10](../RE-001-foundation-unwind-pair/) and both of its
immediate destructors be reproduced with a single element model?

## Observations

At ELF VA 0x23a1f3c the call e8 8f dd fd ff reaches the complete
.text FDE [0x237fcd0, 0x23800ab). This is the only incoming direct
call in the E8/E9 scan. The 987-byte post-ThinLTO STT_FUNC matches
921 bytes raw and 919/919 outside 17 four-byte PLT32 and GOTPCREL
fields. Only one .text FDE matches. CFI and the 44-byte exception
table agree. One relocation-qualified match, zero raw-identical or
unmatched collector bodies. Only rust-alloc dependency credit.
No acceptance gate change.

The deque cleanup calls at +0x30d and +0x384 reach 0x2501670. Its
calls at 0x25016e0 and 0x2501700 reach 0x24b4d50. The vector cleanup
at +0x371 reaches 0x2313020. Its calls at 0x2313050 and 0x23130b0
and the call at 0x243a7e0 in the promotion's vector cleanup reach
the same element destructor at 0x230eae0. This ties both exception
paths to the same 176-byte row.

## Interpretation and controls

The [ring probe](../RE-002-node115-alloc-ring-row-units/probe.rs)
uses an opaque potentially unwinding drop. With ((), O<22>) the
collector and both immediate helpers match outside relocation fields
(281 and 194 helper bytes). With (u64, O<21>) the collector text,
fields and exception table still agree but the deque destructor grows
to 313 bytes and the 194-byte vector destructor differs outside
relocations. Treating the entire row as the drop unit explains the
helper pattern. This cannot identify the application key or replace
the real sender and buffer destructors. Only the collector is registered.

[census.py](census.py) reuses the [deque comparison](../RE-001-foundation-deque-collect/)
and checks the addends, encodings, destinations, GOT resolutions,
memcpy import and unwind slot. [Records](census.json) preserve raw
differences, helper checks and both CFI and exception streams. The
verifier rejects all 7,896 single-bit mutations, shifts and length
changes by one byte and redirection of each masked operand. No
non-call data or vtable binding identified. Recursive helper identity,
linked layout, allocator internals and whole-ELF identity remain open.
Next isolate the drop at 0x230eae0.

## Reproduce

From the repository root on Linux x86-64 with CPUs 0–4, Python 3.12.3
with assertions, pyelftools 0.33 and Capstone 5.0.7. The [build](build.sh)
uses rustc 1.95.0 with ThinLTO, overflow checks, three codegen units,
the sysroot and the repository L1Map source. Only objects are emitted.
No captured or probe code executes. Both builds must have identical
object hashes.

```sh
p=research/work-items/RE-001-foundation-record-collect
d=work/record-collect-replay
bash "$p/build.sh" "$d"
python3 -B "$p/census.py" "$d" > "$d/replay.log"
cmp "$d/replay.log" "$p/offline.log"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Rebuilt with l1_map.rs at 59acb350b5, remapping the checkout root to
`.` for stable panic paths. The probe object hashes changed. All archived
function bytes, field offsets and destinations stayed identical. ThinLTO
local symbol suffixes can change with the object hashes.
