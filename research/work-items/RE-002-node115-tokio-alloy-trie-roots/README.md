# RE-002 · Alloy block roots and inlined proof retention

The Linux x86-64 node #115 image at `artifacts/node/115/hl-node` has SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Under its observed link layout, **35,703 / 35,703 raw bytes** agree
across 15 complete FDEs. The proposal gains 2,154 raw-equal bytes over
those registrations at `098867a48bfa57b667068bc478dafc6abb3540e8`.
Earlier partial placements of three BranchNodeCompact constructors
already account for some of the linked bytes.

| Start | Rust probe method | Raw before link | Linked, all equal | Fields |
| --- | --- | ---: | ---: | ---: |
| 0x1436aa0 | BranchNodeCompact::new | 426 | 474 | 12 |
| 0x144cc20 | BranchNodeCompact::new | 427 | 474 | 12 |
| 0x144f630 | Bloom::accrue_raw_log | 798 | 812 | 4 |
| 0x430d1b0 | HashBuilder::resize_masks | 965 | 1,027 | 16 |
| 0x430d5c0 | HashBuilder::log_key_value | 554 | 609 | 14 |
| 0x430d830 | HashBuilder::root | 311 | 342 | 9 |
| 0x430d990 | HashBuilder::update | 24,302 | 25,942 | 425 |
| 0x43140f0 | ordered_trie_root_with_encoder, envelope | 933 | 999 | 17 |
| 0x43144e0 | ordered_trie_root_with_encoder, receipt | 3,311 | 3,482 | 47 |
| 0x43155c0 | ProofRetainer::maybe_track_nontarget | 229 | 241 | 3 |
| 0x43558f0 | Drop tracing Span | 109 | 123 | 4 |
| 0x4355da0 | Drop tracing EnteredSpan | 173 | 195 | 6 |
| 0x43570d0 | Drop tracing Option of Inner | 31 | 35 | 1 |
| 0x45a8d10 | BranchNodeCompact::new | 426 | 474 | 12 |
| 0x5bd4190 | BranchNodeCompact::new | 437 | 474 | 12 |
| Total | | 33,432 | 35,703 | 594 |

The [earlier block-roots probe](../RE-002-alloy-block-roots/README.md)
uses alloy-trie 0.9.5, alloy-primitives 1.6.1 and alloy-consensus 2.1.1.
This experiment reproduced all 30,423 bytes of its three stored compiler
sections. Four probe codegen units produce the update with the proof
branches inlined. Twelve produce the envelope caller and five give the
receipt caller. The other twelve rows use the four-unit build. No single
build or original codegen partition is established.

The [input](input.bin) agrees on all 33,327 bytes outside compiler fields
and 105 within. The [linked sections](linked.bin) include every field
as emitted by rust-lld. [links.json](links.json) records the original
differences, fields, linkage choices, controls and final comparison.

## Layout evidence and uncertainty

* The checker searches complete equal-size FDEs twice, withholding every
  compiler field using 00 and then ff. The update and its two callers
  have one candidate apiece. Nearest-to-update selects the smaller
  HashBuilder and tracing helpers when the same input fits multiple sites.
  It checks the chosen Span and EnteredSpan sites against the separate
  [helper anchors](anchors.json).
* The four-unit object has 20 consecutive anonymous string sections
  totalling 558 bytes, found exactly once at 0x7ca2da. A corresponding
  2,016-byte run of 63 descriptor and table sections is unique at
  0x6485090. The 44 panic locations agree by crate and source suffix,
  line and column. File lengths are adjusted only after matching the
  paths. A 376-byte table in the run also matches both caller objects.
  Data and table contents receive no byte credit.
* Both callers use the nearest matching source descriptor to the update
  group when multiple locations fit. Each constructor uses the respective
  ordered copy of the three branch source locations. The update uses the
  truncation text nearest its string pool. The two 16-byte constants in
  root take the first aligned match. The two-byte format literal from
  .rodata.str1.1 takes the first matching string after a terminator.
* The checker locates 18 HashBuilder and two proof callsites by tracing
  metadata and reverse pointers. It identifies the bytes vtables by five
  ordered dynamic references each. The pinned [proof comparison](../RE-002-node115-tokio-alloy-trie-proofs/check.py)
  and [update comparison](../RE-002-node115-tokio-alloy-trie-update/check.py)
  provide the metadata, descriptor, GOT, PLT and linker readers.
* The Display reference in log_key_value and the TrieMask formatter
  have 44 and 16 candidate FDEs respectively. Selecting the helper nearest
  the group's keccak256 and the helper nearest track_branch reproduces
  their addresses. Nearest-to-update fails both tests. These choices
  reflect prior layout observations and do not prove generic identity.
  The dispatcher reference selects the 448-byte implementation for the
  448-byte emitted helper and the other dispatcher for the 686-byte
  helper. The 650-byte versus 686-byte callee difference remains open.
* Controls reject all 46 alternative bindings, including the alternate
  dispatcher, rotated branch descriptors, and second choice of aligned
  constants. All 594 fields displaced by eight, 30 shifted starts and
  35,703 one-byte flips are rejected.

These links depend on the observed ELF layout. No captured instructions
are supplied to the linker. Earlier callee size differences, including
encode_2718, reserve and root in other codegen partitions, remain separate
from a matching reference. The 825-byte retain_unchecked was matched in a
separate proof build. This packet does not establish the complete source
graph, all callees, whole-ELF equality or any completion gate.

## Offline replay

Use Rust 1.95.0 on Linux x86-64 with GNU as, C tools, a populated Cargo
cache for the locked probe, and Python with assertions, pyelftools and
Capstone. Saving temps only for the final probe keeps the compilations
small. The [offline log](offline.log) records both independent runs.
From the repository root use these commands.

```sh
set -eu
p=research/work-items/RE-002-node115-tokio-alloy-trie-roots
h=research/work-items/RE-002-alloy-block-roots/harness
(cd "$p" && sha256sum -c MANIFEST.sha256)
mkdir -p work
out=$(mktemp -d "$PWD/work/trie-roots.XXXXXXXX")
for pass in first second
do
    d="$out/$pass"
    mkdir -p "$d"
    cp -a "$h" "$d/input"
    for n in 4 5 12
    do
        CFLAGS=-g0 CARGO_INCREMENTAL=0 CARGO_TARGET_DIR="$d/$n-target" \
            cargo +1.95.0 rustc --manifest-path "$d/input/Cargo.toml" \
            -j2 --locked --offline --release --bin hl_tr_probe -- \
            -C save-temps -Ccodegen-units="$n"
        mkdir "$d/$n"
        cp "$d/$n-target"/release/deps/hl_tr_probe-*.o "$d/$n/"
    done
    python3 -B "$p/check.py" "$d" "$out/$pass-link"
done
cmp "$out/first-link/placed/normal" "$out/second-link/placed/normal"
```

The recorded runs reused each pass's dependency build between unit counts,
clearing the probe outputs between them. The commands above isolate every
unit count. The two full projected ELFs were equal. The raw symbol reports
differed on 51 lines only in the numeric suffix after .llvm. The checker
retains both the raw symbols and the normalized report, removing those
suffixes for presentation after verification. No captured executable,
linked probe or linked output was run. Alloy crates are used under their
published MIT or Apache-2.0 terms. See the included upstream licenses.
