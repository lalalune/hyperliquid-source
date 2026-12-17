# RE-005 #3912: TWAP fixed-u64 writer with successful and failed growth

Component action-wire; encoding only. Linux x86-64 hl-node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Independent MIT Rust, source checkout `120f0989056f10690d71bf72f5fde8537d040ba5`.
No target execution, interpreter, signing, network service or new dependency.

## New implementation and overlap

`src/node115-twap-action-wire/u64_growth.rs` recovers the complete observable
fixed-u64 write operation at **0x3d520d0..0x3d52264**, under a valid byte-vector
and conforming allocator contract. It adds successful growth, exact logical
capacity requests, repeated growth, failure injection and preservation of the
committed prefix. The existing `cancel_writer.rs` in the signing-input crate
only writes into a fixed spare slice with growth unavailable. Its prior packet
and the older RE-015 Python model are not credited again. This is a source
recovery, not a new target code extent or compiler-byte identity claim.

The prior worker packets closed owned writer relocations and growth-helper
CFI; they did not implement this fallible width helper in Rust. The three
width callees of the prior cancel integer writer are 0x3d51d10, 0x3d51f40 and
0x3d520d0; this selects the highest. The higher-address 0x57d08e0 copy was
inspected but excluded because its TWAP caller binding was not established.
The registered seed catalogue has no inferred address seeds. Current component
and catalogue records retain this crate under action-wire. Pending earlier
worker files and shared alt-chain crates are untouched.

The crate's `lib.rs` is pinned by earlier evidence. The new source is therefore
compiled directly by this packet's probe and its own boundary test, without
changing the pinned library or its export surface. **Library integration remains
open**; callers do not yet select this implementation through Cargo's library
API. No new top-level crate, shared registry, generated file or gate changes.

## Static observations

Coordinates are original ELF VAs; replay resolves executable section offsets
and parses actual .eh_frame records. The 404-byte body decodes into 108
instructions, all structurally reachable. Calls are treated as returning for
CFG traversal; structural reachability is not a feasibility claim.
`observations.txt` retains instruction bytes and all three binding xrefs:

- Cancel 0x46abec0..0x46ac018 calls the integer writer at 0x46abfa4 and
  0x46abfde. Both destinations are 0x3d517e0..0x3d51a52.
- The integer writer shifts the input right by 32; its wide branch calls
  0x3d520d0 at 0x3d51880 with the vector pointer and value. Unlike the minimal
  encoder, the selected helper always emits cf plus eight bytes.
- Vector capacity, pointer and length are at +0, +8 and +16. A full vector
  requests max(8, 2*capacity) before writing the marker. Failure returns RAX=0.
- At 0x3d520f8 the helper writes cf, then publishes length+1 at 0x3d52107.
  Less than eight remaining bytes requests max(8, 2*capacity, old_length+9).
  Failure returns RAX=1, retaining the marker and any successful first growth.
- Successful growth installs the returned pointer and the requested logical
  capacity. BSWAP and a qword store emit the payload; length advances by eight
  and RAX=2. This helper does not promise a second return word; the integer
  caller supplies the error detail 0x2600000003 itself.
- Two direct finish_grow calls target 0x43bd550; two defensive reserve calls
  target 0x43bd910. The growth helper rejects size > 2^63-alignment before
  allocation. Here size and alignment are one, so the byte limit is isize::MAX.

The defensive reserve branches are unnecessary under the declared contract:
initial growth always supplies at least one spare byte, and data growth at
least eight. The Rust type enforces length <= logical capacity <= isize::MAX;
external mutation and invalid native pointers are excluded. The callback sees
layout-valid requests and can reject allocation. Actual storage uses fallible
Rust allocation; allocator rounding cannot change the tracked logical capacity.
No allocator internals or native pointer/ABI representation are reconstructed.

## Reproduce and evidence

From repository root, without arguments or tracked writes:

```sh
python3 research/work-items/RE-005-i3912-action-wire-rebuild-u64-growth/replay.py
(cd research/work-items/RE-005-i3912-action-wire-rebuild-u64-growth && sha256sum -c MANIFEST.sha256)
```

Requires installed rustc 1.95.0, Python 3 and capstone 5.0.7. The replay uses the
unchanged repository ELF/FDE parsers. `inputs.json` pins source, probe, parsers
and compact observations. Builds run sequentially under fresh temporary paths
in ignored `work/round8-16/`, edition 2024, opt-level 0 and 3, overflow checks
on. Only independently authored Rust executables run. No Cargo dependencies
are needed by this helper. A replay in another checkout path needs no prebuilt
artifact, work index, absolute path or repository mutation.

Each build checks 20,664 synthetic cases: capacity 0..40, every valid prefix
length, eight values including both sides of the u32 boundary and u64::MAX,
and success/first-request-failure/second-request-failure. Tests compare bytes,
logical capacity, request sequence and return tag. Results per build: 328
marker failures, 2,408 data failures, 17,928 successes. Debug and optimized
outputs agree. The separate layout test checks seven boundaries without huge
allocations, including exact isize::MAX and doubling beyond it. `cases.tsv`
retains eight compact original Rust outputs (capacity, prefix length, failing
request, value, status, final capacity, requests, bytes; a dash denotes empty
output).

The test oracle expresses the statically observed transitions; it is not an
execution differential against the target. Twenty-one changed instruction
anchors are rejected independently of the binary digest. Four rebuilt Rust
mutations (marker, endian, minimum growth, failure status) fail comparison.
`validation.txt` records the original replay, compiler and static results.
The warning in its final mutation build is expected: changing DataFailure to
MarkerFailure makes that enum variant unused. No failed check was bypassed.

## Limits and remaining work

This recovers valid-buffer behavior with an allocator policy boundary; it does
not establish raw or normalized compiler identity, allocator implementation,
unwind equality, native layout/ABI equality, full action serialization, or
whole-component/ELF identity. The enclosing integer and cancel callers are
bound statically, not rebuilt or newly credited. Extremely large allocations
are checked arithmetically, not attempted. Next: integrate through a separately
reviewed update to pinned library evidence, then compare a native-layout Rust
build including the same allocator and caller code-generation context.

## Repository verification

Initial `make doctor verify` and final `make verify` passed. Final verification
reported 39 imported files, 10,062 packet manifests and 72,976 entries
(2,651 pre-existing grandfathered references). Logs are retained under
`work/round8-16/`. A separate temporary directory replay with copied source,
packet and parser files, and a symlink to the authenticated target, passed;
this checks relocation of the replay, not a second full repository build.
Full-suite/catalogue testing remains assigned to the coordinator. No literal
or inventory interpretation was changed, so `make reproduce` was not required.
Pre-commit fetch reached `cf51c042c7d695aca6412205b9bdc4dca3e42913`.
The new `RE-005-i3912-action-rmp-calls` packet closes dispatcher relocations;
its scope does not overlap this width helper. Neither permitted TWAP crate
changed between the base and that reviewed main. No merge, rebase or push.

The first staged whitespace check rejected an empty final TSV cell. The compact
case record now represents an empty byte string with a dash; replay checks that
representation explicitly. No commit was created by that failed check.
