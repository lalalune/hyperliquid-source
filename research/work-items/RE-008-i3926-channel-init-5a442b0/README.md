# RE-008 #3926 — Which values are released if channel construction unwinds?

Consensus, Linux x86-64 node #115. ELF VAs in `artifacts/node/115/hl-node`,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source reference `52b4ce7fb0`. Two complete FDEs, distinct Rust functions.
No gate change.

## Evidence

| FDE [start,end) | Payload model | Size | Raw equal | Equal outside RELA |
| --- | --- | ---: | ---: | ---: |
| 0x5a442b0..0x5a44381 | Task | 209 | 194 | 189/189 |
| 0x5a444e0..0x5a445ad | Stored | 205 | 190 | 185/185 |

The ownership paths in [offline.log](offline.log) use decoded instructions,
RELATIVE slots, panic Locations and constructor call-site tables.

* In 0x2af0660, `node/src/consensus/server.rs` 83:40, 0x2af28dd calls
  through 0x64e74b0 to 0x5a79040. Its 0x5a791a9 LEA addresses the
  16-byte label `forwarded in msg`. The call at 0x5a792ca to allocation
  failure through 0x64df490 has landing pad 0x5a7933f. At 0x5a7934a
  that pad calls 0x5a442b0 with rsp+0x80.
* In 0x4faf560, `node/src/consensus/rpc.rs` 101:37, 0x4faf736 calls
  0x5ab72c0 directly. Its corresponding allocation error at 0x5ab746b
  leads to 0x5ab74a7 and the call at 0x5ab74b2 to 0x5a444e0, again
  with rsp+0x80. The tables establish exceptional control flow.
  Whether the allocation failure actually unwinds at runtime is open.

Both cleanup paths drain through receiver +0x1a0 and transmitter +0x80.
The first repeats through tag 0x8000000000000003 inclusive, calling
0x5818e00 then 0x5a4c620 for live entries. Its block link is at +0x808
and the sized free uses 0x820. The second uses byte tags through 1,
0x5819590 then 0x5a4e770, link +0x608 and free size 0x620. These sizes
agree with the initial allocations and 32 slots of 64 and 48 bytes
respectively plus 32 bytes. The optional table at +0x100 supplies a
+0x18 callback with data from +0x108, also on unwind.

## Implementation and comparison

The MIT probe uses the batch 17 Task and Stored layouts and allocator
with locked Tokio 1.53.1. Instantiating unbounded_channel produces
these two ArcInner drops. The transparent Entry wrapper consumes its
message exactly once to model an outlined drop. Names and original
generic boundaries remain inferred. The allocation follows the earlier
consensus Arc slow paths 0x5a8d900 and 0x5a8d490 for these payloads.
No separate pop, payload, constructor or upstream library credit here.

[bodies.bin](bodies.bin) concatenates the two untouched STT_FUNC bodies.
[census.json](census.json) lists offsets, hashes, destinations and comparison
results. Each object has three PLT32 and two GOTPCREL fields of width
four with addend -4. Binding those fields to the observed edges predicts
all bytes. The checker follows both linked local calls, compares object and
linked unwind against the target including four LSDA entries apiece,
and rejects truncation, extension and each single-bit mutation by
comparison or destination checks.

The same build also matches the Stored pop at 0x5819590, 462/471 raw,
459/459 outside three fields. The panic paths differ, both ending in
`sync/mpsc/list.rs` at 416:45. Task pop measures 426 versus 510.
Payload helpers measure 816 versus 188 and 156 versus 132. Their
implementations, callback tables, allocator and whole-ELF placement are
outside these two matches.

## Reproduce

Linux x86-64, rustc 1.95.0, LLVM 22.1.2, Python 3.12.3, Capstone 5.0.7
and pyelftools 0.33. Run at repository root. Offline, static, no probe
or capture execution. [build.sh](build.sh) pins the Cargo.lock digest
and records flags. The static link allows unresolved allocator imports.
LLVM force-import-all reports failed imports for external declarations
including the allocator. The build exits successfully and the calls
remain relocation boundaries. These settings are experimental.

```sh
set -eu
p=research/work-items/RE-008-i3926-channel-init-5a442b0
(cd "$p" && sha256sum -c MANIFEST.sha256)
for n in 1 2; do
    d=work/channel-init-5a442b0-$n
    bash "$p/build.sh" "$d"
    python3 -B "$p/census.py" "$d" >"$d/replay.log"
    cmp "$p/offline.log" "$d/replay.log"
done
objdump -d -Mintel --start-address=0x5a442b0 --stop-address=0x5a44381 artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x5a444e0 --stop-address=0x5a445ad artifacts/node/115/hl-node
```

One codegen unit preserves both extents but substitutes unsigned >=
at the next tag for unsigned > at the observed threshold, two mismatches
each. Omitting forced imports or dropping the message in place gives
196 and 194 bytes with different unwind records. Next reconstruct
the caller at 0x5ab72c0 and check its two separate allocation pads.
