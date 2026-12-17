# RE-002 #3929 · httpdate in Linux x86-64 node #115

Target SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Question for foundation / vendored-crates — which source candidates reproduce the
date formatter and conversion, and where does the node use their outputs?
All addresses below are ELF VAs unless marked as file offsets.

## Evidence

- Change types: non-ui
- Test results: Boat Linux AMD64, base `9bb25687dd3dbc774a2d3ac010f348e82793d54c`.
  Run the commands below. The integration submission identifies the tested commit.
- Proof of change: two pinned rebuilds, five FDEs, two caller sequences and
  seven unique data references previously masked in the two registered windows.
- Runtime logs: [offline.log](offline.log) contains static comparison output,
  compiler details, caller instructions, operand destinations and rejection controls.
  Neither the node nor the probe runs.

```sh
make doctor
make verify
p=research/work-items/RE-002-node115-dep-vendored-crates-httpdate-proof
python3 "$p/verify.py" >work/httpdate-replay.log
cmp "$p/offline.log" work/httpdate-replay.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Requires work/index/node-115-fde.tsv and Cargo's local registry cache with
httpdate 1.0.3 and 1.0.4 (MIT OR Apache-2.0). Archive checksums in verify.py
are checked before extraction. The log includes both packaged VCS revisions.
No upstream source or executable is shipped here. The probe uses rustc 1.95.0
edition 2021, -O, overflow checks, embedded bitcode, ThinLTO and saved
temporaries. The remap prefix reproduces the observed build path for panic
metadata. These are replay choices. In a preliminary 1.0.3 ThinLTO build
without overflow checks the conversion occupied 1020 bytes, 14 short.
The small probe needs no allocator override or reconstructed Cargo graph.

## Observations

RE-002-node115-vendor-inventory lists only src/date.rs. RE-002-build-provenance
records one directory marker at file offset 0x43e135 within the 58-byte path
starting at 0x43e118. Neither pins a version. The sv1 and sv2 lockfiles in
RE-002-node115-thinlto-std-vendor-census select 1.0.3 for research builds.
The catalogue labels both windows 1.0.3. No httpdate seed appeared in
seed-candidates.json. The verifier checks indexed starts and lengths against
the PC-relative FDE records in .eh_frame, decodes whole extents and walks
direct branches from entry with call fallthrough. Reachability is structural,
without exception edges or a proof of returning calls.

| Function | VA | Raw bytes equal per fresh object | Prior open fields | Newly located offsets |
|---|---|---:|---:|---|
| Display::fmt | 0x2e58750 | 468/528 | 9 | 2b 39 1ca 1e8 201 |
| From<SystemTime> | 0x2e58960 | 1002/1034 | 4 | 3dd 3fb |

Both archives give identical unlinked section bytes in each row. All 92
differing bytes are exactly the four-byte PC32, PLT32 and GOTPCREL fields
listed per build in the log. RE-002-node115-thinlto-constant-references
records 51 and 52 already account for ten fields. Its partially linked
bodies differ at exactly the other 52 bytes. No prior bytes enter compilation.

For the coordinator, the seven offsets above are candidates to reduce that
existing mask by 28 bytes, leaving 24. No new window or coverage credit.
The verifier searches RELATIVE addends for the compiler's ordered 7 and 12
three-byte strings and for the unique path plus length, line and column of
each of five source locations. It checks each unique base plus object addend
against the decoded instruction destination. The tables start at 0x6453ef8
and 0x6453f30. Swapping in Tuesday for Monday invalidates the first table.
The three remaining literal references match bytes but have 96 or 151 possible
locations. Two Debug vtables and the direct Timespec call also remain open.
Helper labels in the log come from object symbols. FDE membership of their
destinations alone cannot verify their implementations.

## Caller boundary and inference

At 0x2e6e632 and 0x2e71335 the GOT slot 0x64e89a8 selects the conversion.
The callers save RAX, pair its address with the formatter from 0x64e89a0,
and pass that pair via RCX to 0x1680500 through 0x64df6f0. Redirecting the
formatter relocation to conversion fails the boundary check. Both load
0x6457170 as writer vtable. Its +24 entry selects 0x2e6ea50, which checks
the accumulated length against 30 and copies via memcpy into storage at +24.
Its error locations point to z_vendor/hyper/src/common/date.rs. The formatter
calls through +24 at 0x2e588f6 after checking a 29-byte UTF-8 buffer.
This supports Hyper date cache refresh and TLS initialization as suggested
by the catalogue. It does not establish every indirect caller or runtime path.

The two date.rs files differ at the RFC850 parser's separator check at
index 9. Neither compared body discriminates that edit. Exact release,
local modifications outside these paths, original build flags and private
integration remain unknown. A reachable parser comparison would help
distinguish the releases. No registry, gate or progress file changes.
