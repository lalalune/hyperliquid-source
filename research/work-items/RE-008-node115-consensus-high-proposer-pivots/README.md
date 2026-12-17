# RE-008 · Consensus proposer pivot selection and four-row ordering

Issue #3926, Linux x86-64 node #115, `artifacts/node/115/hl-node`,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source reference 22c136c024d583586506aed02c782544d0a8651d. Static analysis
only. No captured execution.

## Evidence

Change types: non-ui

Proof of change: Four unregistered complete FDEs from the large-array
arms of the [proposer routine](../RE-008-proposer-selection-115/PROOF.md)
now have independently compiled matches. The 28 records in `edges` follow
direct calls and indirect RIP-relative calls through R_X86_64_RELATIVE
writers. The paths start at 0x595cb30, use different sort wrappers and
converge on shared helpers. All coordinates are ELF virtual addresses.

| Initial call | Wrapper | Drift sort | Quicksort | Recursive pivot | Scratch sort | Four rows |
| --- | --- | --- | --- | --- | --- | --- |
| 0x595e2a9 | 0x4f3d890 | 0x4f756f0 | 0x4e93770 | 0x4e675f0 | 0x54011a0 | 0x53df410 |
| 0x595df7e | 0x4f411b0 | 0x4f4fce0 | 0x4ea62a0 | 0x4e675f0 | 0x54011a0 | 0x53df410 |
| 0x595e2bf | 0x4f415f0 | 0x4f5fae0 | 0x4e7e930 | 0x4e69260 | 0x54223a0 | 0x53df9f0 |

Quicksort calls both the pivot and scratch routines. The scratch routine
calls the four-row helper twice. The intermediate helper names are inferred
from the call graph and generated Rust structure. Only the pivot and
four-row bodies are claimed here. The first two paths share one pair of
bodies, counted once.

| FDE start | Rebuilt Rust core specialization | Equal outside fields | Raw equal |
| --- | --- | ---: | ---: |
| 0x4e675f0 | median3_rec, descending count/key | 259/259 | 259/271 |
| 0x4e69260 | median3_rec, time/optional key | 394/394 | 394/406 |
| 0x53df410 | sort4_stable, descending count/key | 424/424 | 424/444 |
| 0x53df9f0 | sort4_stable, time/optional key | 875/875 | 875/895 |

The pivots test the span against eight and shift it right three bits.
The offsets scale by 128 and 224, consistent with four and seven strides
of 32 bytes. Direct calls at +58, +80 and +106 each return to the same
function entry by relative addressing. These operands remain unmasked.
The event comparisons transform binary64 words before ordering presence
tags and 20-byte keys. The fallback path reverses both unsigned columns.

The harness adapts the adjacent
[short-sort model](../RE-008-node115-consensus-high-proposer-order/README.md)
and reuses its hash-checked ELF reader. It uses ordinary stable sort on the
event tuple, stable sort by reversed fallback tuple, and one codegen unit.
The explicit event cmp closure in the earlier harness with one codegen
unit produced 389 and 877 bytes for the event helpers, missing 406 and 895.
The choice of source spelling and CGU layout is a reproduction condition,
not a claim about original source. Both builds use Rust 1.95.0 edition 2021,
opt-level 3, ThinLTO, checked overflow and vendored tikv-jemallocator 0.6.0.

Each compiled function is selected by Rust core symbol and full size,
checked against its FDE and the corresponding #115 FDE. The only differing
bytes are the 16 four-byte displacements listed in `records.json`.
Each rebuilt R_X86_64_GOTPCREL has addend -4. On both sides the FF 15
instruction resolves to the ELF's R_X86_64_GLOB_DAT memcmp@GLIBC_2.2.5
slot (rebuilt 0xbb048, target 0x64dfb50). The target lacks static text
relocations. The kind there follows from the actual instruction and GOT
writer. The original source operands are intact in `bodies.bin`.

Test results: Two fresh empty-home builds agreed on all four functions
and relocations. All 4,032 one-bit mutations at individual byte positions
across the two images were rejected. Additional tests change a recursive
call, an incoming edge and relocation metadata, and exercise large-array
ordering with repeated keys, signed zeros and NaNs.

Runtime logs: [Offline verification](offline.log). From the repository
root with Python 3.12.3, GNU binutils 2.42, a C toolchain and rustup, run

```sh
P=research/work-items/RE-008-node115-consensus-high-proposer-pivots
python3 -B "$P/verify.py"
python3 -B -m unittest -v tests/test_consensus_high_proposer_pivots_115.py
export CARGO_TARGET_DIR="$PWD/work/proposer-pivot-test"
(cd "$P/harness" && TMPH=$(mktemp -d) && CARGO_HOME="$TMPH" cargo test --offline --locked && rm -rf "$TMPH")
(cd "$P" && sha256sum -c MANIFEST.sha256)
```

The verifier runs `cargo +1.95.0 rustc --release --offline --locked -- -C link-arg=-Wl,--emit-relocs`
twice. The release executable is read only. Link layout changes can affect
the archived hashes.

## Limits

All four windows are Rust core dependency comparisons under consensus.
No first-party credit or gate change. The larger sort wrappers, indirect
runtime implementation of memcmp, unwind details and whole proposer
function remain outside the comparison. Next check the scratch helper
at 0x54011a0 against both calls into 0x53df410.
