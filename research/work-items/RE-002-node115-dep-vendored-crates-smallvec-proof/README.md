# RE-002 #3929 SmallVec reserve callers on Linux x86-64 node #115

Foundation / vendored-crates. Tested base `7f21f18d2f99514a8d8d5c84635931ecb883bada`.
Target `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
All addresses are ELF virtual addresses before PIE load bias.

## Question and changes

Can one published source connect the three 1.16.6-labelled reserve windows in
`dep-vendored-crates-01.json` to the 1.13.2-labelled grow windows in
`deps-wave-3929.json`? Both RE-002-node115-vendor-inventory and
RE-002-build-provenance record an unversioned smallvec directory. The observed
`z_vendor/smallvec/src/lib.rs` suffix alone leaves the question open.
No SmallVec-specific seed supplied a boundary.

This packet adds an independent Rust probe, a static verifier, its raw log and
a manifest. No new window, ownership change or gate credit. The probe exports
push and grow to keep both instantiations visible. With push alone rustc inlined
growth in the exploratory build. The first byte-element probe for 253 used
offset 256 and yielded 147 bytes, inconsistent with offset zero and 143 bytes.
The final probe uses char throughout as a four-byte layout witness.

## Observations

| Inline count | Reserve FDE | Bytes | Capacity / spilled length offsets | Direct try_grow FDE | Helper bytes, node / 1.13.2 / 1.16.6 |
|---|---|---:|---|---|---|
| 59 | 0x2ea5bf0 | 145 | 240 / 8 | 0x2ea63a0 | 448 / 494 / 477 |
| 17 | 0x2ea5e90 | 141 | 0 / 16 | 0x2ea6560 | 443 / 478 / 453 |
| 253 | 0x2ea5f20 | 143 | 0 / 16 | 0x2ea61d0 | 455 / 490 / 465 |

Each caller compares the capacity word to inline count + 1 and selects
the spilled length above the inline limit. The checked increment and
power-of-two rounding converge on the same overflow block on failure.
Success calls the capacity-specific grow peer. Its first comparison agrees
with the caller threshold and the helper scales lengths by four. The caller
returns on 0x8000000000000001 in RAX, dispatches zero to panic and passes
the other error payload to handle_alloc_error.

The replay reads all three prior linked excerpts and confirms **375/429**
raw equal bytes. Each new unlinked build has **339/429** raw equal and
**333/333** equal outside 24 four-byte fields. Each caller has one PLT32
grow call, four PC32 data references and three GOTPCREL calls (ELF types
4, 2, 9 respectively, addends -4). Six zero bytes inside these fields
already agree across the three callers. No other mask or operand rewriting.
The log gives offsets, object and node hex, actual relocation destinations
and CFI per caller. The verifier reads FDEs from .eh_frame via index hints,
checks ranges and registry hashes, decodes complete instruction streams,
checks internal jump boundaries and compares caller CIE and FDE instruction
bytes including padding. It follows R_X86_64_RELATIVE entries for the path
and for the three GOT slots to separately registered expect_failed,
panic and handle_alloc_error bodies. Both literal references resolve to
`capacity overflow` at 0x62499d.

| Location role | #115 line,column | 1.13.2 | 1.16.6 |
|---|---|---|---|
| reserve expect | 1230,14 | 1230,14 | 1393,14 |
| infallible panic | 321,54 | 321,54 | 368,54 |
| grow layout unwrap | 338,46 | 338,46 | 387,46 |
| grow length assertion | 1177,13 | 1177,13 | absent from extracted list |

These are four shared sites, repeated across three pairs. The comparison
uses the SmallVec path suffix and exact line and column, ignoring the
different build prefixes. Helper extraction selects RIP-relative LEAs to
24-byte Location records with the target's 57-byte path and corresponding
object data relocations. The two growth builds differ in helper size and
neither standalone helper series reproduces the registered ThinLTO bodies.

## Inference and limits

1.13.2 explains all four source coordinates and caller code simultaneously.
1.16.6 explains the caller instructions but fails the location test. Treat
the existing labels as rebuild inputs. Exact release, local fork status,
original features, element type, private callers and link graph remain open.
No private behavior is required to explain the three reserve bodies.
Coordinator candidate for stronger provenance on the three existing rows
only. A next check would compare neighboring releases at these same sites
and reproduce the helper ThinLTO context. No whole-ELF or runtime claim.

## Reproduce from repository root

The probe uses rustc 1.95.0 on x86_64-unknown-linux-gnu, -O, overflow
checks on, no LTO, sequential rustc invocations, no Cargo graph. The union,
const_generics, const_new and write features follow the existing
RE-002-i3929-idna-icu-smallvec-impl-serde-census harness. Both upstream
archives are MIT OR Apache-2.0. SHA-256 pins are in verify.py and offline.log.
Stage missing archives once from the public registry or local cache.

```sh
mkdir -p work
for v in 1.13.2 1.16.6; do
  test -f work/smallvec-$v.crate || curl -fsSL "https://static.crates.io/crates/smallvec/smallvec-$v.crate" -o work/smallvec-$v.crate
done
```

Offline checks (requires the existing node-115-fde.tsv index).

```sh
P=research/work-items/RE-002-node115-dep-vendored-crates-smallvec-proof
make doctor
make verify
python3 "$P/verify.py" > work/sv115-replay.log
cmp "$P/offline.log" work/sv115-replay.log
(cd "$P" && sha256sum -c MANIFEST.sha256)
```

Both builds also undergo an in-memory corrupt-object test. Changing only
the PLT32 symbol index to another valid growth specialization must fail the
capacity check despite identical caller code, CFI and diagnostic locations.
No captured executable is run.
