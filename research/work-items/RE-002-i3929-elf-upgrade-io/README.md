# RE-002 #3929 • Hyper upgrade dispatch and the 96-byte receiver

RR04, ELF integration, Linux x86-64 node #115
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference checkout `cf51c042c7d695aca6412205b9bdc4dca3e42913`.
Static dependency evidence only. No gate change or registration.

## Question and inference

The [AsyncWrite comparison](../RE-002-node115-hashbrown-async-write-raw/README.md)
excluded the vtable with the same five-byte flush body and a 96-byte
receiver. The [probe](upgrade.rs) forces Hyper's real HTTP upgrade future
for server AddrStream. This accounts for both tables at **0x6452480 and
0x64524c0**, the conversion site and the receiver of the resulting
fat pointer. It also connects the receiver to the independently measured
[tracing callsite](../RE-002-i3929-elf-tracing-metadata/README.md)
at 0x64f2830. The exact concrete type and crate version remain inferences.

## Observations

The [report](offline.log) retains full raw bodies, relocation fields, target
destinations, object hashes and caller excerpts. All addresses are original
ELF VAs. For file offsets subtract 0x1000 for .text, 0x2000 for
.data.rel.ro, 0x3000 for .data and zero for .rodata. The seed catalogue
has no inferred address seeds. FDE bounds come from decoded .eh_frame.

Both unplaced tables match all 152 file bytes, including 15 zero pointer
words. Each R_X86_64_64 edge in the objects has a corresponding
R_X86_64_RELATIVE slot in the target. The first descriptor has size
96 and alignment 8, with drop at +0 and five write methods at +24..+56.
The second repeats the header and adds poll_read at +24. Its next five
entries repeat the write methods in order. At +72, **0x6452508 points
back to 0x6452480**. The last entry at +80 reaches a 14-byte getter
whose build symbol is hyper::upgrade::Io::__hyper_type_id.

| Entry | FDE start | Target bytes | Unplaced comparison |
| --- | --- | ---: | --- |
| drop | 0x2dfded0 | 80 | qualified, both close calls use 0x64dfe78 |
| poll_read | 0x2e4a970 | 5 | qualified, jumps to 0x5cdfa50 |
| poll_write | 0x2e4bec0 | 5 | qualified, jumps to 0x5cdfc90 |
| poll_flush | 0x2e4beb0 | 5 | raw |
| poll_shutdown | 0x2e4bed0 | 83 | unmatched, probe 98 |
| poll_write_vectored | 0x2e4bf40 | 36 | qualified, calls 0x5cf2650 |
| is_write_vectored | 0x2e4bf30 | 3 | raw |
| type ID | 0x2e2f8b0 | 14 | qualified, 16-byte pool value differs |

FDE 0x2a66330 (17,196 bytes) requests 96 bytes at 0x2a699cd through
0x64df480, copies six 16-byte chunks and writes the data pointer at
rsp+0x19d0. At 0x2a69a52 it loads 0x64524c0 and stores it eight bytes
above the pointer. At 0x2a69a6c it passes the pair by address through
0x64e7128 to 0x2e70270. The compiled UpgradeableConnection::poll has
the same conversion with different stack offsets. Its relocation to
the full descriptor is followed 25 bytes later by the GOTPCREL field
for Pending::fulfill. This is a local caller comparison only.

Pending::fulfill matches the complete 473-byte FDE outside 20 fields.
The interest load addresses 0x64f2840. Three references to 0x64f2830
resolve to metadata at 0x6457e20. The expected message at 0x61e92c and
the field error string at 0x61e0fc match exactly. The panic Location
at 0x6457e98 has the same line and column (238, 9) as the build.
The target stores its file path twice at 0x439d7a and 0x61e8ae. The
source build path differs. The 32-byte formatting Value table at
0x6457220 matches before relocation, with method 0x5d00090 unverified.

Following the compiled references also identifies oneshot send
0x2e6e7c0, drop of Upgraded 0x2e6f9a0, boxed Io 0x2e6fc50, Hyper Error
0x2e6f8d0 and oneshot Sender 0x2e6f830. All five match outside their
relocations. This links the [previous send comparison](../RE-002-node115-tokio-oneshot-senders-link/README.md)
to the upgrade path. The boxed drop reads drop, size and alignment from
the vtable and uses 0x64df4a0 for both sdallocx sites.

## Comparison limits and controls

Across 17 distinct FDEs (eight entries, three forwarding targets,
Pending and five related functions), **two raw, twelve qualified,
three unmatched**. Among the fourteen successful comparisons 2,026
of 2,317 raw bytes match, including 2,009 of 2,009 outside fields.
Only the four-byte fields of compiler PC32, PLT32 and GOTPCREL relocations
are excluded (types 2, 4, 9). No target-derived placement. Counts include
previously registered code. No new byte credit or twin inference.

The build matches Registration::poll_io at 0x5cf2650. PollEvented read
is 561 vs 576 bytes, write differs at 138 of 411 non-field bytes. See the
[separate Tokio build](../RE-002-node115-tokio-driver-link/README.md)
for earlier witnesses. Shutdown still uses fd +24, shutdown and errno
imports at 0x64e06a0 and 0x64dffc8, with target Location
tokio/src/io/poll_evented.rs:302:26. A smaller standalone AsyncRead +
AsyncWrite trait probe with the system allocator produced a 5-byte
drop thunk and 80-byte shutdown. Neither mismatch is counted as a match.

Of 19 RELRO pointers 136 bytes backwards, eight satisfy both table
layouts and the getter check. The [HTTP switch](../RE-002-i3929-elf-http-errors/README.md)
entry 0x6453b90 is one false positive by distance alone. The three
32-byte pairs share type ID storage 0x452330. Three 80-byte pairs use
0x452ca0, but 0x64522b8 uses 0x452af0. The 96-byte pair alone uses
0x451cf0. These groups are within-image observations. The checker
rejects a shifted base, 32-byte receiver, corrupted back-edge, drop,
write slot, type getter and interior read address. With the seven earlier
pairs and this eighth one, eight of the 16 RR04 code-table edges left
by the HTTP packet remain outside these families.

## Replay

Run from repository root on Linux x86-64 with rustc/Cargo 1.95.0,
Python 3.12.3 and pyelftools 0.33. The existing h2 tracing harness
lock pins Hyper 0.14.29, Tokio 1.53.1 and tikv-jemallocator 0.6.0.
The script builds only library inputs and the independent probe, with
ThinLTO, overflow checks and saved compiler objects. No executable runs.

```sh
p=research/work-items/RE-002-i3929-elf-upgrade-io
for d in streamA streamB; do
    bash "$p/build.sh" "$d"
    python3 "$p/check.py" "work/$d" >"work/$d.report"
    cmp "$p/offline.log" "work/$d.report"
done
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Two clean output directories gave identical reports. Remaining gaps
include the three mismatches, source TypeId, deeper callees, allocator
identity, unwind bytes, the whole caller and final link. Next inspect
the three 288-byte back-edges beginning at 0x6406d88.
