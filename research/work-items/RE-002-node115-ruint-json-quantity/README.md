# RE-002 · #3929 · U64 quantities in a JSON string reader

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Can the signed authorization readers' smaller pair of quantities be
reproduced with the available Rust dependency sources?

## Native evidence and attribution

The FDE at 0x1efca80 calls 0x29ffb40 twice, at operand offsets 2026
and 2738. A 120-byte sequence adapter at 0x1d6ee40 calls it at offset
70. The corresponding callers of 0x43c4dd0 are 0x401f5f0 and
0x3eecde0. Both long callers use a different function at offsets 528
and 1835 for the adjacent wide quantities. The 33 relative labels in
each switch table reproduce the compiler case destinations, including
every repeated label. Four references in each function share a vtable
whose formatter uses the unsigned width 8 and the hex-string diagnostic.
The object resolves the formatter to
`ruint::support::serde::HrVisitor<64, 1>` and the parse call to the
U64 implementation of `FromStr`. Each native parse call reaches a
124-byte FDE. These observations support the ordinary ruint JSON reader.
The enclosing application types remain inferences.

The sole proposed window is 0x29ffb40..0x2a000f4. All 1,316 literal bytes
agree, and 1,317 of 1,460 raw bytes agree directly. The compiler emits
36 unresolved, four-byte RELA operands. The body in [bodies.bin](bodies.bin)
retains every zero placeholder. There is no placement or relaxation.
The other five 1,460-byte FDEs were checked too. The scores in
[comparison.json](comparison.json) give raw equal bytes and literal
mismatches in domain order. Only 0x43c4dd0 also passes the literal check.

That second reader remains a control. The [peer audit](../RE-005-node115-reuse-callee-audit/)
reports 12 same addresses, 9 displacement-only cases, 10 without a callee
FDE and five different cleanup extents. At +913 the first reader calls
0x29ecce0. At +1403, +1416, +1429 and +1442 it calls 0x29e1a00. Both
are 103 bytes. The second reader calls 0x4355b20 (258 bytes) at all five
sites. One compiler section cannot establish that both helper sets came
from this build. Neither the second reader nor the helpers, callers,
tables or formatting code receive credit.

## Source and version controls

An initial [reduced probe](short.rs) exercised plain, optional and vector
reads of U64, U256, B256 and Address. With the five corresponding Wave 3
dependencies, rustc 1.95.0, crate name `json_quantity`, v0 names and 16
codegen units it produced a **1,468-byte** U64 section, SHA-256
`9e2ccaa1560280918c58216a5f2f715d52d94bb23fbaeac79cfe011980e6c056`.
The size mismatch disqualifies it.

The successful probe extends the pinned [Wave 3 matrix](../RE-002-node115-thinlto-wave3-census/w3_matrix/)
with one `ex_vec_serde` instantiation of U64. This uses ruint 1.18.0
(MIT) and serde_json 1.0.154 (MIT OR Apache-2.0). Two independent
compilations generated identical codegen unit 15. A separate direct
serde_json 1.0.152 dependency built from the 37 checked-in Rust sources
under `src/global-constants/vendor` preserves every byte of this function
and the same relocation layout, formatter and case labels. It reproduces
all ten native source descriptors across the two readers. The 1.0.154
probe has `read.rs:597:9` where both native readers have
`read.rs:570:9`. This distinguishes the tested versions even though
the code alone does not. The [release census](../RE-002-node115-serde-json-release-sites/)
also allows 1.0.149 through 1.0.151. No unique version, complete build,
full dependency or component closure follows.

## Offline replay

Use the x86-64 release tree from the [locked offline builds](../RE-002-node115-thinlto-external-slots-link/#replay)
or build just the matrix as below with its locked packages available.
The compiler driver resolves direct libraries by Cargo fingerprint, prints
their hashes and captures raw compiler objects in place of a link step.
The comparison reads the ELF statically. No captured executable runs.

```bash
set -eu
p=research/work-items/RE-002-node115-ruint-json-quantity
w=research/work-items/RE-002-node115-thinlto-wave3-census/w3_matrix
d="$(mktemp -d)"
CARGO_TARGET_DIR="$d/wave" RUSTFLAGS="-C save-temps" cargo +1.95.0 build \
    --release --locked --offline --target x86_64-unknown-linux-gnu --manifest-path "$w/Cargo.toml"
release="$d/wave/x86_64-unknown-linux-gnu/release"
python3 -B "$p/build.py" --wave-release "$release" --out "$d/control" --alternate
for copy in a b; do
    python3 -B "$p/build.py" --wave-release "$release" --out "$d/$copy"
    python3 -B "$p/rebuild.py" --objects "$d/$copy/objects" --alternate "$d/control/objects"
done
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

[Offline logs](offline.log) record both compiler checks. The verifier
tests every single literal mutation, skipped relocation, displaced start
and table-label change. A mutation inside a relocation still passes the
literal comparison but changes the decoded destination. The latter
check demonstrates why operand and callee evidence is separate.

