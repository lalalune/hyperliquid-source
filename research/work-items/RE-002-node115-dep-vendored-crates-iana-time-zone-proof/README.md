# RE-002 #3929 • Linux x86-64 node #115 • iana-time-zone

Target SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Replay base `9bb25687dd3dbc774a2d3ac010f348e82793d54c`. All addresses are
ELF virtual addresses before load bias. Scope is the Linux fallback and its
OpenWrt reader cleanup. No registry or gate change.

## Evidence

The vendor inventory records only src/tz_linux.rs. Build provenance records
one unversioned directory at 0x44909e. The ELF has that exact suffix within
a 68-byte path at 0x449081. Four RELATIVE pointers from actual code-referenced
locations bind that path to line/column 13/14, 42/15, 143/29 and 149/29.
The rebuilt location records agree on all four coordinates (truncate,
replace_range and two quoted splits). Build directory lengths differ.

The byte catalogue labels 0x162aff0 as Chrono current_zone. At 0x162b065
it calls via slot 0x64e1b80 into 0x2e9ba00 with stack result storage.
The comparison against r12 (0x8000000000000000 at 0x162b03c) branches on
inequality to 0x162b144, which references /usr/share/zoneinfo via 0x6405958.
This fits the successful name fallback in chrono 0.4.38 offset/local/unix.rs.
The inner routine calls 0x2e9af00 at 0x2e9bc33. That OpenWrt parser loads
IterWords::next via 0x64e8a48 and has eight call-r14 sites.

**Coordinator candidate** • foundation, Rust core drop glue emitted by
iana-time-zone, [0x2e9b520,0x2e9b542), FDE 0xd9dfa8. No overlapping
catalogue window observed. Two calls (0x2e9b4a8 and 0x2e9b511) pass
rsp+0x80 then resume unwind via 0x63f0a50. Both source relocations name
the same BufReader<File> destructor. Its 11 instructions skip deallocation
when [rdi+8] is zero, otherwise pass [rdi], size and zero flags to the
allocator. Both paths tail-jump to close with the fd at +40.

The ordinary allocator probe produced 30 bytes here and 1039/1608/771
bytes for inner/config/iterator (rustc 1.95.0 -O -Coverflow-checks=yes,
rlib -Clinker-plugin-lto, driver -Clto=thin -Csave-temps, same driver
without the global allocator). The locked jemalloc build gives 34 bytes,
26 equal raw. Both GOTPCREL fields at decimal offsets 20 and 30 are
resolved by symbol using the unique RELATIVE slot for 0x635de30
(catalogued _rjem_sdallocx) and GLOB_DAT for close. Applying G + A - P
to the object yields **34/34** with no remaining mask. This uses known
target placement and allocator attribution. Dynamic libc behavior and
allocator implementation are outside this proof.

## Reproduction

Run from root with cached Cargo inputs, rustc 1.95.0, Capstone 5.0.7,
pyelftools 0.32 and the node-115 FDE index. The probe is only linked.
Cargo.lock pins the experiment, including MIT OR Apache-2.0 iana-time-zone
0.1.65 (archive e31bc9ad994ba00e440a8aa5c9ef0ec67d5cb5e5cb0cc7f8b744a35b389cc470,
crate VCS 3726968181ae67d95c8de2f750a95b9c703ae4c8). Cargo uses
--frozen --release -j2 and saves ThinLTO objects under work/iana-target.

```sh
p=research/work-items/RE-002-node115-dep-vendored-crates-iana-time-zone-proof
python3 "$p/verify.py" >work/iana-replay.log
cmp "$p/offline.log" work/iana-replay.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

The verifier checks raw PC-relative FDE starts and ranges against the
index, linear decode and local immediate branch boundaries. It rejects
a flipped branch opcode and a flipped masked GOT displacement. The log
lists raw difference offsets in decimal and relocation offsets/destinations
in hex. Only four-byte PC32, PLT32 and GOTPCREL fields with addend -4
are excluded from object comparisons. Inner, config and iterator match
738/738, 1454/1454 and 739/739 remaining bytes. These three already
registered bodies use more masks here than partially linked comparisons
for inner/config. The iterator also has prior 0.1.60/0.1.63 matches.
This supports compatibility with one public source build. Exact vendor
revision, private edits elsewhere, original Cargo graph, flags and runtime
reachability remain unknown. Next compare remaining helper bindings and
prefix constants across competing releases. No whole-node equivalence.
