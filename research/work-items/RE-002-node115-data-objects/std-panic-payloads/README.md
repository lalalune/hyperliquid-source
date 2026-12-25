# RE-002 #11363 · Which panic payload methods are actually linked?

Foundation, Rust std dependency, Linux x86-64 node #115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Reference 9fa1c04165a443d24a86480827008f21aa62b7b0. Offline static analysis.

## Evidence

Change types: non-ui

Proof of change: core-option-unwind ended at the direct call to ELF VA
0x5c812d0. The existing catalogue compares both payload tables but omits
their nine dynamic records. The table bytes alone cannot distinguish
method order because each relocated pointer is zero on disk.

The handler tests AL bit 0 at 0x5c812e0. Set (including encoded length
87 from Option unwrap) branches to 0x5c8131a, halves the length with SHR
and selects the static table at 0x64c3188. Clear initializes the formatted
payload with 0x8000000000000000 and selects 0x64c31c0. The two LEAs at
0x5c81339 and 0x5c81307 use compiler objects 125 and 126. Both calls
use slot 0x64ec640 with RELATIVE at 0x15b388 targeting 0x5c9b316.
The cleanup path calls through 0x64df4a0 then calls 0x63f0a50.

| Offset | StaticStrPayload | FormatStringPayload |
| --- | --- | --- |
| +0 drop | null | 0x5c743a0 |
| +8 size, +16 alignment | 16, 8 | 32, 8 |
| +24 Display | 0x5ca75c0 | 0x5ca5f50 |
| +32 take_box | 0x5ca6200 | 0x5caa170 |
| +40 get | 0x5ca61e0 | 0x5caa0d0 |
| +48 as_str | 0x5ca61f0 | 0x5cad600 |

Names follow compiler relocations. The drop and formatted as_str symbols
are shared implementations. Static as_str returns two words from RDI.
Formatted as_str clears EAX and returns. No inference of unique source
ownership from a shared body.

Runtime logs: records.json contains readelf records, input hashes, FDEs,
trial and placed bytes, hook differences and offsets into decoded linked.hex.

## Reproduce

From repository root on Linux x86-64 with Python 3.12.3, binutils 2.42,
rustc 1.95.0 (59807616e), bundled rust-lld and libgcc_s.so.1. Use the
existing chrono-writer-relocations release dependencies and glue.rs
with upstream licenses intact. No captured executable runs.

```sh
make fde-index
p=research/work-items/RE-002-node115-data-objects/std-panic-payloads
python3 "$p/replay.py" work/target/assets-fees-book-jem/release/deps >work/payload11363.json
cmp work/payload11363.json "$p/records.json"
(cd "$p" && sha256sum -c MANIFEST.sha256)
objdump -dr "$(rustc --print target-libdir)"/libstd-*.rlib | sed -n '/^000.*9panicking13panic_handler0B5_>:/,/^$/p'
```

## Implementation and comparison

The stock std archive handler spans 157 bytes and references rust_dealloc.
Two independent compile_object builds (ThinLTO, opt-level 3, 16 CGUs,
PIE, overflow checks) yield the 154-byte handler referencing rjem_sdallocx.
Shared linking rejects local-exec TLS. Use a nonexecuted PIE probe with
all glue CGUs, unresolved imports allowed, relaxation disabled and the
Unwind_Resume PLT entry placed at 0x63f0a50. Place the five named data
sections together. Measure slot offsets from trial GOT 0x6500000. For
each slot use its own link origin and take only the specified four-byte
fields from that link. No masks on the handler or nine table methods.
The hook comparison alone excludes 23 four-byte object relocations
(PC32, PLT32, TPOFF32, GOTPCREL) at hook_disp32 offsets.

## Results and limitations

Test results: Both builds agree. Four of ten trial bodies match and all
ten placed FDEs match (744 bytes). Hook is normalized only, 63 differing
bytes with 384 of 476 bytes outside relocation fields. Swapping static
get and as_str placements leaves both vtables unchanged and changes
exactly two RELATIVE records. All 22 endpoint mutations differ.
Propose nine 24-byte RELATIVE windows from 0xfb5f8 through 0xfb6cf
inclusive plus the hook GOT pair (248 bytes total). No additional table
or text credit. Base make verify passed. Base make catalogue-check failed
on stale research/catalogue/components.json. No gate requested.

Other GOT destinations, receiver calls, TLS layout and whole-link order
remain open. Next follow get and take_box into the two Any tables at
0x64c3e20 and 0x64c4120 and compare their type_id relocations.
