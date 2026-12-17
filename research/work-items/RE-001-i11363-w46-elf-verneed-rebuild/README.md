# RE-001 / #11363 / #3929: rebuild the ELF version-requirement object

Worker 46; component `elf`; Linux x86-64 node **#115** only, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Checkout base `c12acbcf5ea6d31ba3992ce2cf40fe5e6ac8f177`; refreshed origin and
verification records are in `checks.json`. All authored files are in this packet.

**Result: 960/960 raw-equal bytes** for the complete `.gnu.version_r` object,
VA/file offset `0x370c`, exclusive end `0x3acc`. No mismatches, normalization,
masked bytes, or object/target relocations intersecting this range. Two Rust
object builds are identical; payload alignment is four bytes in both. This is a conditional data-object reconstruction,
not a reconstruction of the original link or import graph; no gate is requested.

## Bounded question and prior evidence

Can an independently authored Rust serializer reproduce the complete loader
version-requirement object, rather than merely parse its records? The existing
`RE-002-node115-libstdcxx-abi` packet supplies seven libraries, 53 named versions
and their IDs; it explicitly claims no source build or equal bytes. The existing
`RE-002-node115-versioned-imports` packet explains the distinction between weak
symbols and version requirement flags. Neither is changed or credited as new.
The refreshed origin/main search found no corresponding rebuild packet.

`requirements.json` reuses the semantic library/name/index/revision census from
`RE-002-node115-libstdcxx-abi/evidence.json`. Flags are zero, checked against all
53 current target records through the full byte comparison. Those metadata are
captured observations, not recovered source declarations or a licensed upstream
import graph. All new Rust/Python implementation is independently authored MIT;
no decompiled source, original machine code, or raw target data initializes the
compiled object.

## Implementation and evidence

`verneed.rs` builds one compiler-emitted `.rodata.node115_verneed` static array.
It computes the ELF name hash from ASCII version names; encodes little-endian
fields; places seven 16-byte Verneed headers before 53 16-byte Vernaux records;
and computes counts, relative links, auxiliary starts and terminal zeros.
`replay.py` supplies typed semantic declarations and resolves string offsets by
exact NUL-terminated name lookup in the authenticated target `.dynstr`. It does
not read `.gnu.version_r` to construct compiler input. Target section bytes are
used only as the comparison oracle and retained raw evidence.

All seven headers precede all auxiliaries. Each header's `vn_aux` is relative to
that header, not the section start. Each library's final `vna_next` and the final
`vn_next` are zero. The independently generated geometry and hashes account for
494 bytes. Captured revision/flags/version IDs account for 226 bytes, and
externally supplied `.dynstr` layout offsets account for 240 bytes. These are
field provenance categories, not additional equal-byte credits.

`measurements.json` retains all 60 target/rebuilt 16-byte records, exact tool
versions/options, compiler object hashes, both-build result, section hashes,
byte comparison and corruption-control differences. `readelf-hex.txt` is raw
GNU readelf output; `rebuilt.bin` is the Rust compiler's 960-byte static payload.
The rebuilt symbol has value zero and size 960 in its four-byte-aligned section.
ELF section geometry bounds this object independently of unwind/function seeds.
Only the payload is rebuilt: the compiler section is SHT_PROGBITS, whereas the
target section is SHT_GNU_verneed. Final section-header type, link, info, flags
and placement are not a claimed match and require final linker integration.
`.dynamic` binds `DT_VERNEED=0x370c` and `DT_VERNEEDNUM=7`. Every ELF relocation
section is scanned for writes in or conservatively overlapping the range; none
are present. String offsets and section-relative links are integer data, not
relocations. No address adjustments are applied.

## Reproduce

From repository root on the authorized Linux checkout:

```sh
python3 research/work-items/RE-001-i11363-w46-elf-verneed-rebuild/replay.py
(cd research/work-items/RE-001-i11363-w46-elf-verneed-rebuild && sha256sum -c MANIFEST.sha256)
```

Requires the materialized authenticated artifact, Python with pyelftools and the
pinned rustc 1.95.0 toolchain. Only authored source is compiled; no produced code
or captured binary is executed. Four serial compiler invocations use at most one
build job: two unchanged builds, a changed version ID, and a changed version
name. The exact compiler flags are recorded in `measurements.json`; builds use
`--crate-type=lib --emit=obj`, optimization level 2, panic abort, one codegen unit,
Rust 2021 and the x86_64-unknown-linux-gnu target. No Cargo dependency graph,
linker, service, network, target execution, or external source download is used.
Transient build files remain in this packet's ignored `.replay/` directory.
`--record` deliberately refreshes measurements and retained bytes; the default
mode verifies them without modifying committed evidence.

Controls flip each of the 960 candidate bytes independently, reject both shorter
and longer extents, and reject an absent dynstr name. A compiled changed-ID input
produces precisely one mismatch at offset 118. A compiled changed-name input
produces mismatches only in its hash/name-offset fields; the complete differences
are retained. Exact comparison includes all fields, padding and terminal zeros.
Baseline `make doctor` and `make verify` passed; concise check results and log hashes are
in `checks.json`, with verbose logs under ignored `work/`. Final full-suite and
catalogue checks belong to the coordinator. No inventory or literal analysis was
used or changed, so `make reproduce` is not applicable to this packet.

## Limits and next question

The arrangement of headers before auxiliaries is an observed layout reproduced
here; this does not identify the original linker or its options. Library order,
version order, version IDs, flags and `.dynstr` layout are input contracts, not
independently recovered from a source dependency lock. The 960 equal bytes must
not be reported as 960 bytes of independently recovered import provenance. The
GNU version-index table, dynamic symbols/string table, whole ELF link, runtime
library availability and actual loader behavior remain outside this claim.
No TLS, numeric formatting, RR04 implementation or shared registry was changed.

Next: derive the same semantic requirements and string layout from the final
licensed source-built import graph, then substitute them for captured inputs
without weakening this exact object comparison.
