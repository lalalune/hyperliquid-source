# RE-002 #3929 · Rebuilding the #115 libcore region

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base b7afab26968638c5f50e58fd5f8796fe725a398a. Dependency rust-core.
Can one frame-pointer policy explain the disjoint groups reproduced with
forced and disabled frame pointers? Do callers in other sysroot crates
actually select the rebuilt methods?

## Observations

The prior [linked image](../RE-002-node115-std-float-link/README.md)
agrees with all 66,271 bytes at [0x167bb81,0x168be60). We recheck its
184 indexed FDE extents against the ELF CIE pointer, encoding, initial
location and range. Function comparisons exclude 1,376 padding bytes.
The [five-formatter experiment](../RE-002-node115-core-frame-profile/README.md)
tested yes and no. Here we build the complete core crate five ways and
test every emitted .text._R section against all 184 ranges (64,895 bytes).

| Input | Unique raw | Unique masked only | Multiple candidates | No candidate | Internal calls/jumps confirmed |
|---|---:|---:|---:|---:|---:|
| Published core | 6 | 82 | 25 | 71 | 88 |
| O3 yes | 2 | 57 | 10 | 115 | 47 |
| O3 no | 4 | 18 | 9 | 153 | 0 |
| O2 yes | 0 | 26 | 9 | 149 | 1 |
| O3 non-leaf | 6 | 77 | 20 | 81 | 69 |
| O3 non-leaf debuginfo=2 | 6 | 79 | 20 | 79 | 69 |

O3 non-leaf reproduces all 69 yes and all 31 no candidate ranges plus
three more. The two original sets are disjoint. Adding debug info gains
three and loses StrSearcher::new at 0x167ff90. That last profile has
1,270 unique raw bytes and 31,833 unique relocation-qualified bytes.
Eight published candidates remain outside it, including ByteStr Display,
IPv6 Display and five ambiguous write_fmt bodies. Duration fmt_decimal
at 0x16864b0 spans 1,535 bytes. Both the published and debug profile
sections span 1,542. The earlier linked probe remains useful there.

Incoming references use the [identity packet](../RE-002-node115-rust-sysroot-identity/identity.json)
as a selection list and archive pin. Of 9 alloc and 175 std placements
with consistent or corrected labels, 4 and 123 respectively pass the
named section, supported relocation, extent and masked-body filters.
Of 126 call/jump references with a core substring and -4 addend, eight
resolve through actual RELATIVE GOT entries to unique candidates in
both published and debug builds. Four reach fmt::write (0x1680500),
one reaches Formatter::debug_tuple_field2_finish (0x167f3d0), and three
StdoutLock sites reach slice::memchr::memrchr (0x1681990). The caller
archive determines grouping. The other 118 references remain unqualified
by this test. Names must agree after substituting only the core crate
disambiguator between builds.

## Method and controls

[Build provenance](../RE-002-build-provenance/provenance-115.json) records
rustc 1.95.0 commit 59807616e1fa2540724bfbac14d7976d7e4a3860.
The node comment contains its short hash. The [vendor inventory](../RE-002-node115-vendor-inventory/inventory.json)
has no directory named core. Its vendor/fork path search cannot exclude
a patched sysroot. We use the installed rust-src (MIT OR Apache-2.0),
384 dependencies pinned by SHA-256 of sorted library-relative checksum
lines from rustc dep-info, and the identity packet's published libcore
archive hash. No third-party source or objects are redistributed.
Bootstrap enables compiler-internal library features and the non-leaf
option for this local experiment. O3 non-leaf is a reproducing setting.
The original build flags, local patches, Cargo graph, ThinLTO imports,
generic iterators, option/result and drop glue outside this interval
remain open. No new window or gate credit is requested.

[Offline output](offline.log) lists the six columns in table order.
Each VA has = raw, ~ masked only, ? multiple or - absent, followed by
published candidates. Patterns count any candidate. Text hashes cover
concatenated .text._R contents in section order. Only four bytes per
object PC32, PLT32 or GOTPCREL relocation are ignored. For unique
callers Capstone locates call and jump instructions, and we follow
disp32 directly or through the ELF GOT to check named destinations.
Edges use instruction VA/type->callee VA. Other fields include data
references. Outside_hits includes unresolved or out-of-set destinations.
These checks do not resolve all relocations or prove whole CFG identity.
An in-memory change to the displacement at 0x167be7c redirects Grisu
format_exact_opt to digits_to_dec_str. It survives masking and fails
the symbol check. A separate first-byte flip also fails body comparison.
The initial concurrent build collided on rustc intermediate filenames.
The replay uses isolated directories and at most two rustc processes.

## Evidence

Change types: non-ui

Test results: Linux AMD64, Python 3.12.3, pyelftools 0.32, Capstone 5.0.7,
GNU ar 2.42, rustc +1.95.0 with rust-src. Repository preflight make doctor
and make verify passed. Use the existing #115 FDE index from the root.

Proof of change: the matrix above discriminates build profiles across the
same ranges and the call checks reject a valid-slot substitution.

Runtime logs: offline.log from the following static replay. No capture ran.

```sh
p=research/work-items/RE-002-node115-whole-dep-rust-core-proof
bash "$p/build.sh"
python3 "$p/verify.py" > work/whole-dep-rust-core/replay.log
cmp "$p/offline.log" work/whole-dep-rust-core/replay.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
```
