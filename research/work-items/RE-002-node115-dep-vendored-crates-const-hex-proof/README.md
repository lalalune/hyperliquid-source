# RE-002 #3929 · const-hex array32 caller in Linux x86-64 node #115

Target SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Checkout base `84def82733afe92191af3414a7ad7e3c440596e8`. Scope is the
vendored-crates dependency and one existing ThinLTO wave 2 window.

## Evidence

**Coordinator candidate** — upgrade the existing [census](../RE-002-node115-thinlto-wave2-census/census.json)
entry at `0x2a31740..0x2a3178d` from 73/77 to 77/77 linked bytes.
No new extent. The independent Rust probe emits exactly the census bytes
at bodies.bin offset 195619. Its sole object relocation is GOTPCREL at +24
against decode_to_slice_inner. Looking up the unique .got RELATIVE relocation
to the [previously linked decoder](../RE-002-node115-const-codecs-link/README.md)
at 0x167a9c0 gives slot 0x64e1e48. The decoder matches all 571 bytes of
linked-code.bin at offset 114. Applying 0x64e1e48 - 4 - 0x2a31758 to the
probe gives ec06ab03. No masks or copied target fields. Changing the
binding by one slot fails. [Offline output](offline.log) includes raw and
linked bytes, hashes, three .eh_frame extents and selected decoded edges.

**Native use** — in the 0x26e32c0 FDE the length comparison at 0x26e38cf
bypasses this call on inequality. The equal path sets EDX to 66 and calls
the wrapper at 0x26e38da with result storage at rsp+8. The wrapper supplies
R8D=32 to the slice decoder. Inner tag 3 selects a 32-byte copy at result+1
and outer tag zero. Other tags copy 16 bytes at result+8 and set tag one.
The parent branches to 0x26e3f23 on nonzero. Success/error names are
inferred from the matched Rust instantiation. No parent ownership claim.

**Version discriminator** — for 66 bytes starting with ASCII 0X, the
target's cmp at 0x167a9df skips stripping on uppercase X. The shift then
gives 33 against 32 and jne at 0x167a9f6 reaches tag 2 at 0x167aaa0.
Lowercase x passes this length check. The newly built 200-byte 1.20.0
helper ORs the second byte with 0x20 before comparing, so both prefixes
pass this check. This static difference survives relocation and rules out
using this build's helper unchanged. The exact wrapper alone cannot select
a version. Later character validation and runtime reachability remain open.

## Source and replay

The [vendor inventory](../RE-002-node115-vendor-inventory/inventory.json)
and [provenance](../RE-002-build-provenance/provenance-115.json) agree with
the single unversioned z_vendor/const-hex/src/lib.rs in .rodata at file
offset 0x4499e8. The prior decoder probe pins 1.14.0. The wave 2 w2b lock
pins 1.20.0. The local node115-db 1.20.0 copy (MIT OR Apache-2.0, VCS
ff37dd697cb17898b5ebddd36b7aaa7763bd13d7) matches the published archive
under src/ in all 14 files. Neither lock establishes the target Cargo
graph, private changes, flags or uniqueness of the earlier version.

From repository root with work/ present, Python with Capstone and pyelftools,
and rustc +1.95.0 on Linux AMD64, run the following. The verifier hashes
the three local Rust source trees and builds sequentially with -O, edition
2021, std and alloc for const-hex, cfg-if 1.0.5 and cpufeatures 0.3.1.
This direct rustc replay uses no LTO. No captured executable runs.

```sh
p=research/work-items/RE-002-node115-dep-vendored-crates-const-hex-proof
python3 "$p/verify.py" > work/consthex-replay.txt
diff -u "$p/offline.log" work/consthex-replay.txt
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

The separate [archive audit](archive.log) uses the cached crates.io input.
The regular replay requires only repository sources.

```sh
python3 "$p/verify.py" ~/.cargo/registry/cache/*/const-hex-1.20.0.crate
```
