# RE-006 #3915 · TwapTracker MessagePack dispatch and byte sequence visitor

Orderbook, Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source checkout 6d14818757521dae866a98111cef91987d2bd086. Reuse the independent
RE-008-alt-walked-map-decoders and RE-008-alt-exchange-book-records harnesses
and their locked dependencies unchanged.
The bounded question is whether the six masked readers also agree on their
byte sequence path, the field dispatch and the external operands.

## Observed ELF VAs

| Caller and field evidence | Decoder half-open range | Byte visitor half-open range |
|---|---|---|
| 0x1850600 spot_twap_tracker | 0x1909810..0x190b2c0 | 0x1846b90..0x1846f5b |
| 0x19fd1b0 twap_tracker followed by perp_to_annotation | 0x1c0a6c0..0x1c0c170 | 0x18467c0..0x1846b8b |
| 0x4827e70 spot_twap_tracker | 0x48d49d0..0x48d6480 | 0x481e990..0x481ed5b |
| 0x4b0cef0 twap_tracker followed by perp_to_annotation | 0x48fa0e0..0x48fbb90 | 0x481ed60..0x481f12b |

In the walked-map build the eight target FDEs have complete STT_FUNC counterparts. Each decoder has
a call with displacement at +0xaa2 to its paired visitor. The caller evidence
includes two incoming edges per decoder and two literal references in each
listed caller. The additional spot callers are 0x18bb480 and 0x488c0d0.
Spot/Perp assignment is an inference from the callers and the PerpDex
definition in l/src/trackers.rs. The two market instantiations have identical
unplaced bytes for each function. Count two distinct object bodies across
eight disjoint target extents.

The derived visitor in l/src/book.rs specializes visit_seq to a SeqDeserializer
over copied bytes. It calls the heap, state and waiting visitors' visit_u8
methods (relocation offsets 0x74, 0xbd and 0x1f2). Both invalid_length sites
share the expectation "struct TwapTracker with 3 elements". The decoder's
map arms instead call the waiting reader at +0x26c and the state reader at
+0x334. The harness defaults the waiting map. This correspondence does not
establish the original generic declarations or validity of arbitrary input.

## Exchange-book build

A further pair of orderbook decoders uses a different build context. The
exchange-book harness reproduces both full 6,828-byte FDEs and the two
829-byte visitor callees. Both readers have 6,462 raw-equal bytes and 94
RELA fields. Each visitor has 738 raw-equal bytes and 24 RELA fields. Their
CFI and LSDAs match too. The two visitor records are confirmations only.
exchange.txt uses the same format as bindings.txt, in the column order below.

| Caller and market inference | Decoder half-open range | Visitor via +0xaa9 |
|---|---|---|
| 0x3072f70 Perp | 0x3135b00..0x31375ac | 0x2fcd290..0x2fcd5cd |
| 0x2fd7260 Spot | 0x3235f10..0x32379bc | 0x2fcd5d0..0x2fcd90d |

The two field pointers are 0x794a73 and 0x795ba0. A second spot caller
starts at 0x3043400. Both readers use 0x3035900 for next_key. The map
reader calls at +0x26e and +0x32c select waiting and state respectively.
There are 496 additional checked dispatch cells. The 50 helper bindings
include four with two unmasked unequal bytes each. At 0x30273d0+25 the
object loads a pointer from [rdi+8], while #115 adds 8 to rdi. The same
distinction occurs with displacement 16 at 0x3014c20+37 and 0x3017980+37.
The target branches to 0x3025e80 in all three cases. These Foundation helper
differences remain open. Only their endpoints are used in placement.

## Reproduce from the repository root

Linux x86-64, rustc 1.95.0 (59807616e), offline Cargo cache, pyelftools 0.33,
Capstone 5.0.7. Only builds and static reads. No resulting executable runs.
The standalone harness failed to link six _rjem references. Use the archive
built by the locked serialize census as a link input. The two builds used
separate target directories and archives. The comparator selects objects by
the final linked artifact, excluding stale objects from unsuccessful links.

```bash
set -eu
p=research/work-items/RE-006-twap-seq-1846b90
h=research/work-items/RE-008-alt-walked-map-decoders/harness
s=research/work-items/RE-001-node115-first-party-serialize-census/harness
e=research/work-items/RE-008-alt-exchange-book-records/harness
for i in a b; do
  out="$PWD/work/twap-seq-$i"
  CARGO_TARGET_DIR="$out/allocator" RUSTFLAGS="-C save-temps" cargo +1.95.0 build \
    -j 5 --offline --locked --release --target x86_64-unknown-linux-gnu --manifest-path "$s/Cargo.toml"
  jem=("$out"/allocator/x86_64-unknown-linux-gnu/release/build/tikv-jemalloc-sys-*/out/lib/libjemalloc_pic.a)
  test "${#jem[@]}" = 1
  CARGO_PROFILE_RELEASE_CODEGEN_UNITS=16 CARGO_TARGET_DIR="$out" \
    RUSTFLAGS="-C save-temps -C symbol-mangling-version=v0" cargo +1.95.0 rustc \
    --manifest-path "$h/b/Cargo.toml" --release --locked --offline -j 5 \
    --target x86_64-unknown-linux-gnu -- -Clink-arg="${jem[0]}"
  CARGO_TARGET_DIR="$PWD/work/twap-exchange-$i" RUSTFLAGS="-C save-temps -C symbol-mangling-version=v0" \
    cargo +1.95.0 build --manifest-path "$e/Cargo.toml" --release --offline --locked -j 5
done
python3 -B "$p/tracker.py" work/twap-seq-a work/twap-seq-b \
  work/twap-exchange-a work/twap-exchange-b >work/twap-seq.log
cmp "$p/offline.log" work/twap-seq.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B -m unittest tests.test_alt_state_decoders_115
```

Use --generate to regenerate bodies.bin and windows.json. Use --register
separately to add the four visitors through the shared orderbook registrar
and update the six existing IDs through byte_windows_io. Run make catalogue
and make verify catalogue-check after registration.

## Comparison and limits

All 16 post-ThinLTO alt_state_decode CGUs per harness agree across paired builds. The four
6,832-byte decoders give 25,892/27,328 bytes equal before placement. Their
376 object RELA fields agree with the existing census masks. The four new
971-byte visitors give 3,479/3,884 bytes equal before placement and have
108 RELA fields. All eight agree outside those fields. After placement,
31,212/31,212 bytes agree without masks. Including the two exchange-book
readers gives 42,295/44,868 raw bytes equal and 44,868/44,868 placed bytes
equal over ten extents, three distinct unplaced bodies and 672 fields. Only the 3,884 visitor bytes extend
coverage. The CIE, FDE and LSDA bytes agree after placing the personality
slot and frame references. offline.log includes raw mismatch offsets, field
records, hashes, unwind bytes, literals and witnesses. windows.json separates
new windows, replacements preserving prior candidates, and raw metrics.

Placement is target-assisted. bindings.txt records the observed #115 symbol
addresses from the corresponding operands, keyed by role, decimal object size
and first-use hex offset. The last four columns follow the table order above.
Each symbol has one binding per pair. The verifier computes signed 32-bit
S+A-P displacements from the object relocations, using the slot for GOTPCREL
and the PLT entry for _Unwind_Resume. This tests consistency with a recovered
layout. It does not independently predict link order. It checks all 992 walked-map decoder jump
table cells against object label relocations, relative data pointers, string
bytes, Expected::fmt vtable, seven distinct GOT slots and the PLT jump slot.
Location comparisons translate the two vendored source paths and lengths to
the target spelling while requiring exact line and column. Controls reject
every single-byte low-bit flip, short/long body, +8 operand shift, changed
table cell, changed unwind records and swapped state/waiting tree destination.

Two shared MapAccess::next_key readers serve as additional confirmations.
The decoder calls at displacement offset 0x197 converge on
0x18b1560..0x18b1d66 and 0x4884cf0..0x48854f6 respectively. Each gives
1,922/2,054 unplaced and 2,054/2,054 placed bytes, 33 RELA fields, two
dispatch tables with 243 entries total, and a separate any_num GOT slot
0x64e2830. Four overlapping 16-byte constants match the first and last
16 bytes of user_to_id_to_state and user_to_id_to_waiting. The reader calls
visit_bytes at 0x1840470 or 0x48180f0. Each reader is compared only once.
Their existing windows live in fp-foundation.json. No registration or
additional byte credit for these readers or the ten helper bindings they use.

Across the four main pairs 92 helper bindings agree outside the helpers' own RELA
fields, including the four visitor edges checked in full above. This is
a binding count with repeats. Three drop roles per pair have unequal extents.
The two BTreeMap drops compile to 1,049 versus 1,065 bytes, the state slice
drop to 918 versus 308. Their eight distinct endpoints already belong to
Foundation. Separate matched state, waiting and tracker drops confirm those
addresses via 10 branch references per pair. No credit for those helpers.
Open work includes their code generation, remaining transitive operands,
full data and vtable layout, original Cargo graph, whole-component ownership
and identity. No gate change. Next determine whether the slice drop's nested
map destruction is out of line in the target's 308-byte variant.
