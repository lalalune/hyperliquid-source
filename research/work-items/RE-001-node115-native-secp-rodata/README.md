# RE-001 #3929 · Native read-only data in node #115

Linux x86-64 node #115 SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Baseline `b3cb0dcbab751c3ec8fcfe678eb7c0809c62bdc7`. Foundation research allocation,
native-libraries dependency. Can the live data from both registered secp256k1-sys
C builds be reproduced independently of target placement, including the smaller
objects and shared literals, and every reference from those builds checked?

## Evidence

The [six table comparison](../RE-002-node115-secp-tables/README.md) and
[linked functions](../RE-002-node115-secp-c-link/README.md) already established
the large tables and a linked block hash. They contributed zero data windows.
This replay uses the latter's digest-checked archives, compiler recipe, roots
and natural section order. It checks all 103 source function and target hashes
against the previous build and the registered target extents and raw equality
in dep-native-libraries-02. No function windows added.

[Records](records.json) list each complete object, its preceding fill, the
separate string and vector bytes, and 204 source RELA fields in 54 registered
functions. Addresses are ELF VAs. In this .rodata section VA equals file offset
(`0x430400..0xb9ea40`). [Compiled data](compiled.bin) is in ascending window
order without gaps between excerpts. The [shard](../../data-windows/dep-native-libraries-secp.json)
specifies each excerpt's offset and size.

| Data | Bytes | Raw equal |
| --- | ---: | ---: |
| Six tables at 0x9882e0, 0x9982e0, 0xa182e0, 0xa98500, 0xb18500, 0xb98500 | 2,185,216 | 2,185,216 |
| 27 other static objects in the same link | 918 | 918 |
| Internal alignment fill | 138 | 138 |
| 45 shared merge units | 1,060 | 1,060 |
| Total over 46 disjoint windows | 2,187,332 | 2,187,332 |

The two compiled versions each contribute their own tables at distinct addresses.
The live non-merge block linked at 0x900000 with scratch code, GOT and external
addresses occurs once at [0x9880e0, 0xb9dd00). The link has no node bytes as
inputs. Input section boundaries, STT_OBJECT names, sizes, alignment and zero
fill account for the entire output. Separate SHF_MERGE units come directly
from GCC objects, deduplicated by content. Candidate positions use the prior
link's aligned pool search. This placement is inferred. RIP references test it
independently. For example the string at 0x43241e has four references across
the two versions and is counted once.

The replay decodes from function starts. It checks the displacement offset
and four bytes ending at the instruction boundary (Capstone 5.0.7 reports
disp_size 2 for `66 0f 6f 05 71 6a 66 fa` at 0x63217e7). The 186 PC32 fields
resolve to symbol VA plus addend plus four, including interior offsets.
At 0x63217dc the addend 28 selects 0x988280 in the 48-byte object beginning
at 0x988260. Of 18 REX_GOTPCRELX fields, the LEA at 0x632358a resolves directly
to 0x9882e0. The other 17 use five RELATIVE slots. For example the ADD at
0x632831e uses 0x64ee118 with addend 0xa182e0. All 33 objects and all 45
merge units have witnesses. No GOT, relocation section, executable, unwind,
or other data section is registered here. No data bytes are masked.

## Reproduce

Linux x86-64, Python 3.12.3, pyelftools 0.33, Capstone 5.0.7, Ubuntu GCC
13.3.0-6ubuntu2~24.04.1, rustc 1.95.0 LLD 22.1.2. Use the cached crate
archives for secp256k1-sys 0.10.0 and 0.11.0, VCS revisions
`1e814e76392391fa04edbe06b85117cbac6b0d0b` and
`7758313433794fe50c522b4cfc84f72e9f67c60b`. See [COPYING](COPYING) and
[compiler options](../RE-002-node115-secp-c-link/rebuild.py). From repository root
with work/ present, run the following offline. The original registration used
the same replay with --register followed by make catalogue.

```sh
p=research/work-items/RE-002-node115-secp-c-link
w=research/work-items/RE-001-node115-native-secp-rodata
cache=$(dirname "$(echo ~/.cargo/registry/cache/*/secp256k1-sys-0.10.0.crate)")
lld="$(rustc +1.95.0 --print sysroot)/lib/rustlib/x86_64-unknown-linux-gnu/bin/rust-lld"
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/rebuild.py" "$cache" --cc /usr/bin/gcc --lld "$lld"
python3 -B "$w/replay.py" "$cache" "$lld" >work/secp-rodata.log
cmp "$w/offline.log" work/secp-rodata.log
(cd "$w" && sha256sum -c MANIFEST.sha256)
python3 tools/run_tests.py --only test_node115_data_windows.py test_byte_window_overlaps.py test_registry_loss.py test_byte_progress_snapshot.py
make catalogue-check
```

## Controls and limits

[Offline comparison](offline.log) checks independent rebuilds against the same
digest. Moving each window one byte in either direction fails raw equality.
First, middle and last single-bit mutations fail each data comparison.
The data accounting test initially failed at 2,189,228 versus the previous
hard-coded 1,896. It now checks this exact new population, keeps both original
object checks and totals across sections, and checks isolation from code.
The catalogue advances from 1,896 to 2,189,228 compared non-text bytes on this
base. Historical compiler flags, patch release uniqueness, unrelated consumers
and the remaining .rodata are open. No captured execution or gate change.
Next compare compiler-generated jump tables with local code destinations.
