# RE-002 #3929 · Last nine single-message path witnesses

RR04 ELF integration. Linux x86-64 node #115
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference checkout `cb5e36773a` plus the lane's
[write-zero comparison](../RE-002-i3929-elf-write-zero/README.md).
Static observations and dependency attribution. No gate change or new
registered coverage.

## Bounded result

The [original scan](../RE-002-i3929-elf-tracing-events/README.md)
has 839 individual and 22 joined witnesses and 51 unresolved pairs.
The key is (FDE start, callsite VA) in the registration paths with
exactly one field named message. The checker verifies all 912 keys
against the node's FDEs, metadata cycles and field arrays. It consumes
the 51 outstanding keys exactly once, using the prior evidence listed
below plus nine new paths. These span 360 distinct FDEs and 467
distinct sites across the complete set.

| Evidence | Pairs added | Still open |
| --- | ---: | ---: |
| [Store](../RE-002-i3929-elf-h2-store/README.md) | 19 | 32 |
| [Body](../RE-002-i3929-elf-body-unwind/README.md) | 5 | 27 |
| [State](../RE-002-i3929-elf-h2-state/README.md) | 1 | 26 |
| [Event keys](../RE-002-i3929-elf-event-keys/README.md) | 5 | 21 |
| [Pipe](../RE-002-i3929-elf-pipe-reset/README.md) | 4 | 17 |
| [Write zero](../RE-002-i3929-elf-write-zero/README.md) | 8 | 9 |
| Present comparison | 9 | 0 |

This is a structural path witness for each of those 912 pairs.
It does not establish coverage of all dispatches, multi-field sites,
dynamic subscribers, executable behavior, all ELF data or all functions.
The reconciliation reads prior results, including the five dispatches
listed in the Body packet. Follow those packets to replay their original
path checks. An event template can be shared by distinct callsites and
a single site can have several callers.

## Observations

All addresses are ELF VAs. For file offsets subtract 0x1000 for .text,
0x2000 for RELRO and GOT, 0x3000 for .data and zero for .rodata.
The table gives the selected path to tracing dispatch at 0x5d004c0.
The record method is 0x5d00090 in every case.

| FDE | GOT | Site | Template | Dispatch call | Compiled / target extent |
| --- | --- | --- | --- | --- | --- |
| 0x14f8a80 | 0x64e0868 | 0x64f34d8 | 0x4325d8 | 0x14f95ba | 2478 / 4400 |
| 0x172bf50 | 0x64e04c0 | 0x64f3100 | 0x440db9 | 0x172c2ad | 2178 / 2178 |
| 0x175c220 | 0x64e0878 | 0x64f34f0 | 0x480e4b | 0x175c952 | 2478 / 2478 |
| 0x2e2ade0 | 0x64e0878 | 0x64f34f0 | 0x6173b1 | 0x2e2b512 | 2478 / 2478 |
| 0x2e2a450 | 0x64e8848 | 0x64f2428 | 0x6173b1 | 0x2e2ab04 | 2448 / 2448 |
| 0x2a1c6b0 | 0x64e6fe0 | 0x64f24d0 | 0x44e3c5 | 0x2a1cd83 | 2423 / 2368 |
| 0x2afeb00 | 0x64e75a0 | 0x64f26c8 | 0x443c1c | 0x2afef3f | 2010 / 2003 |
| 0x2b018e0 | 0x64e75f8 | 0x64f2a70 | 0x4457a2 | 0x2b01f0d | 10515 / 15139 |
| 0x2e277c0 | 0x64e8810 | 0x64f23e0 | 0x44d446 | 0x2e282df | 2349 / 4263 |

The first four paths match site and template operands from the fork
build, the remaining five from the vendor build. At 0x2e2ade0 and
0x2e2a450 the very same 31 timeout bytes and Value table 0x6451d80
serve different sites. Each uses the tagged length 63. Conversely
0x175c220 and 0x2e2ade0 reach the same site with different timeout
and table addresses. Their unlinked fork parse sections 144 and 147
are byte-identical. The only different relocation is +361.
Section 144 leads to a 925-byte poll_read_from_io. Section 147 leads
to 969 bytes and matches both actual destinations 0x175bc10 and
0x2e29a10 outside fields. Only the second candidate is retained for
these two paths. It still misses other callees, including parse_headers
at +139 (1707 vs 1803 and 1704) and drop at +2436 for 0x175c220
(113 vs 397). No unique source identity follows from masked code.

The other arguments include the sum of RSP+0x1a8 and RSP+0x190
qwords at 0x14f9517, an idle-connection count at RSP+0xa0, the reset
reason at RSP+8 and the I/O error at RSP+0x78. The dispatcher at
0x2b01f0d receives AL from the indirect call at 0x2b01e47 paired
with bool Display, consistent with the is_end_stream template. The
actual receiver and method behind table offset +40 remain unknown.
At 0x2e281bc the site, enabled helper and template are preloaded
into RBP, RBX and R15. The R12 value stored at RSP+0x90 is formatted
through the same numeric Display as the header count.

## Replay and limits

Use the two offline ThinLTO build pairs from the write-zero packet,
Linux x86-64, Python 3.12.3, Capstone 5.0.7, rustc and Cargo 1.95.0.
From the repository root run the following. No capture or probe runs.

```sh
set -eu
p=research/work-items/RE-002-i3929-elf-message-roster
for d in A B; do
  python3 -B "$p/check.py" "work/thin12$d" "work/vend13$d" >"work/roster14$d.log"
  cmp "$p/offline.log" "work/roster14$d.log"
done
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

[offline.log](offline.log) gives the body hashes, raw bytes from site
load through dispatch, table address and RSP offsets for event, set,
entry, key and message. Object rows end with CGU, section, site,
literal, vtable, dispatch and formatter field offsets, literal size,
argument stack offset and method. Zeros denote a static message.
Operand rows give the resolved four-byte fields of the four aligned
callers. Body rows use the pipe packet's hashes, unwind comparison and
offset/type/addend mask format. Across the four callers and selected
callees 17 distinct FDEs share 15 distinct unlinked byte strings.
None is raw equal. 12284/13999 bytes agree raw, all 12243 outside
compiler relocation fields agree. The five unequal callers receive
no aligned credit. Shifted templates and changed code bytes fail.
Reuse of existing windows, including vendor parse, adds no byte credit.

The stack analysis follows the enabled fallthrough, assumes SysV
preservation, and treats the input counts, receiver and stack values
as live-ins. It verifies argument construction and does not establish
the live-in values, all feasible paths or the transitive call graph.
Held and external rows include unequal callees, force_io_read,
get_default and _Unwind_Resume. Other GOT destinations are logged
without asserting complete binding. Next distinguish parse_headers
and the two different drops reached through the same +2436 field.
