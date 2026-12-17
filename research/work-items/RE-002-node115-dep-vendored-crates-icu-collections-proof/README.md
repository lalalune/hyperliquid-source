# RE-002 #3929 — icu_collections at the #115 composition boundary

Base `2cb8be6cdf3fe771e6f7eea4a9d7c82d633a4e9d`, Linux AMD64 node #115
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static analysis only. This packet qualifies existing foundation vendor windows.
Coordinator should retain their registrations with zero additional byte credit.

## Observations

The two paths in RE-002-node115-vendor-inventory agree with the count and
first file offset in RE-002-build-provenance. Both are under z_vendor with
no version suffix. The archive checksum matches the 1.5.0 entry in
RE-002-i3929-idna-icu-smallvec-impl-serde-census/harness/Cargo.lock.
That lock pins a reference build only.

The old RE-002-node115-icu-char16-trie log compares stored objects for
value_result and next16. Here a fresh reader build reproduces its next16
result and resolves the caller boundary. The dep-vendored-crates-01 registry
labels 0x2e9d040 as icu_normalizer 2.0.1 and 0x2e9c8f0 as icu_collections
1.5.0. An independently written compose.rs using the adapted 1.5.0 reader
also reproduces the caller. These labels cannot pin the production graph.

| FDE start | reference | raw equal / total | four-byte fields |
| --- | --- | --- | --- |
| 0x2e9d040 | compose | 167 / 183 | 4 GOT calls |
| 0x2e9c8f0 | next16 | 1312 / 1436 | 15 Location loads, 15 GOT calls, 1 direct call |

Neither whole body is raw equal. Every differing byte is within a compiler
PC32, GOTPCREL or PLT32 displacement. The verifier checks each destination
against its object relocation role, with no branch or immediate masks.
It decodes the indexed .eh_frame records directly, checks instruction
coverage and internal jump destinations. This is a local CFG check without
a global reachability claim.

All four calls use slot 0x64e8a50. The inferred caller visits the second
character first, splitting supplementary characters into UTF-16 units.
A lead unit must return NoValue or Intermediate. The completed second
character must return NoValue and the first must produce FinalValue with
a valid Unicode scalar. The failure sentinel is 0x110000.
The reader calls 0x2e9c7f0 directly at 0x2e9cc19. Fifteen panic locations
match full target path and reference line/column. The two overflow stubs
load distinct add/subtract messages and share a sink at 0x1680e80.

At 0x2e9d1d0 the small_index candidate independently agrees with three
cptrie.rs coordinates, the exact high_start assertion string and length,
and both checked subtraction destinations. No codepoint body match claimed.

## Limits and negative results

The reference uses ICU4X 1.5.0 (Unicode-3.0, upstream license in archive).
The extraction omits the owning container, substitutes a checked native
u16 slice reader on little-endian AMD64 and forces next inlining. Without
that hint the separate caller probe emitted 75 bytes with calls to next.
The extracted value_result is 270 bytes versus 251 in #115, so the older
243/251 comparison remains unreproduced here. Its target Location at
480:13 and subtraction call are checked separately. Exact zerovec layout,
features, production inlining/LTO, local patches, private callers beyond
this boundary, panic sink internals and runtime equivalence remain open.
No evidence here establishes a private fork or excludes one.

## Offline replay

From the root, place the public pinned input from
https://static.crates.io/crates/icu_collections/icu_collections-1.5.0.crate
at work/icu/ref.crate. The verifier checks SHA-256 before extraction,
compiles only reference objects in work/ and never executes the capture.
The control changes a copy of the real RELATIVE addend to value_result
after digest verification and requires rejection by the slot check.

```sh
p=research/work-items/RE-002-node115-dep-vendored-crates-icu-collections-proof
mkdir -p work/icu
python3 -B "$p/verify.py" work/icu/ref.crate >work/icu/replay.log
cmp "$p/offline.log" work/icu/replay.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

See offline.log for tool versions, input hashes, calls and negative control.
