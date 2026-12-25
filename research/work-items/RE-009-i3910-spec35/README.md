# RE-009 #3910 · The archive scanner's last direct projection

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
All addresses below are ELF virtual addresses. The node and generated
readers were inspected statically. This packet updates the direct
reference comparison for one existing storage window at `0x2698000`.
The projection and tuple destructor remain Rust dependencies.

The scanner's call at `+0x4c4` has its displacement at **+0x4c5**.
In [the previous 251 link](../RE-009-i3910-scan-pair/) it reached a
514-byte `alloc::vec::in_place_collect::from_iter_in_place` with
119 differing bytes after masking its own 12 relocation fields.
The [new DCE link](links.json) reaches a 514-byte function with all
466 non-field bytes and all 12 references matching. Its 1,484-byte
caller now matches **41 of 41 direct references**. The other edge at
`+0x4f9` still reaches the correct 696-byte cleanup in that same link.

| Archive library profile | Scan | Projection | Pair |
| --- | ---: | ---: | ---: |
| stock, the earlier 251 options | 40/41 | 119 differing bytes | 22/24 |
| explicit ThinLTO preparation | 40/41 | 119 differing bytes | 22/24 |
| DCE then ThinLTO preparation | **41/41** | **12/12** | 22/24 |
| ADCE then ThinLTO preparation | **41/41** | **12/12** | 22/24 |

Every row uses **one complete Cargo link**. All four consume the
same staged Rust reader, eight scan methods and root harness. They use
rustc 1.95.0 and LLVM 22.1.2, 32 codegen units and optimization level
3 for the archive library, final application level 2, overflow checks,
ThinLTO and the earlier archive-only inliner threshold 251. See the
[169 input pins](inputs.sha256) and [compiler wrapper](prelink.sh).
The chosen pass order is an experiment. It does not identify the
original node's build flags or the source spelling used by its authors.

## Which compiler decision matters

The positive cases request the compiler's public pass pipeline
`function(dce),thinlto-pre-link<O3>` or
`function(adce),thinlto-pre-link<O3>`, with `-Cno-prepopulate-passes`
to avoid a duplicate default pipeline. Removing the first pass while
keeping the explicit pipeline reproduces the full stock executable
hash. In this build both dead-code elimination passes also produced
the same full executable as each other. There were no hand-edited
objects or intermediate representations.

[The compiler traces](pipeline.log) start at the same unoptimized
CGU 27 bitcode hash. Running DCE alone on that saved module removes
seven loads, five address calculations and two `llvm.assume` calls
from the selected function. The remaining code still checks whether
a nonempty input allocation in 1,000-byte pairs requires shrinking
when reused in 992-byte rows. The Boolean condition is the same
`select i1 A, i1 B, i1 false` in both optimized forms.

The prelink code now lays out the shrink successor next, where the
original layout had placed the common return. The order survives the
ThinLTO import and final optimization. At instruction selection the
control uses `TEST8rr` and the new layout uses `AND8rr` and a comparison
with 1. The first differing instruction at `+0x134` changes from
`84 c8 74 28` to `20 c1 80 f9 01 75 28`. Four displacement sites
move forward by three bytes before alignment absorbs the difference.
The 32-byte iterator slot in CGU 10 still has no lifetime markers and
the scanner module after optimization has the same digest in all four
cases. [pipeline.py](pipeline.py) uses LLVM tools to explain these
decisions. All scores use the objects actually passed to lld.

## One linked path and its unwind evidence

The first saved DCE PIE has the scan at `0x3ba160`, projection at `0x3dbae0`
and pair cleanup at `0x3d2210`. Replay checks the compiler's exact
symbol against the reached object's aliases, the E8 instruction,
signed displacement and linked body hash, including the rejected
control bodies. The same nine projection aliases share one address.
Seven other disjoint reader functions reach this projection as well.
These are separate parser variants in the existing harness and do not
increase the #115 window count.

| #115 | Function | Bytes | Equal before placement | Equal in saved PIE | After prior independent placement | LSDA sites |
| --- | --- | ---: | ---: | ---: | ---: | ---: |
| `0x2698000` | Scanner | 1,484 | 1,330 | 1,332 | 1,484 | 15 |
| `0x231bc30` | Projection | 514 | 470 | 467 | 514 | 7 |
| `0x26b51d0` | Pair cleanup | 696 | 602 | 617 | 696 | 14 |

[Replay](replay.py) checks every compiler relocation, reference
classification and non-field byte. Each masked field is four bytes
wide. The [scan prediction](../RE-009-i3910-archive-scan-match/)
and [independent row placements](../RE-009-i3910-row-link/) predate
these builds. The two helper placements are recomputed from those
recorded destinations and addends. Prediction never uses the
classifier's overlay of measured operands. The PIE column is the
observed equality at unrelated link addresses before any masking.

The compiler object and PIE have the expected CIE, personality,
LSDA and call-site ranges for each positive body. The scanner and
pair have the same raw CFI as the target. In this build the projection
has **four extra terminal DW_CFA_nop bytes**. Its FDE starts at
`0x75c` and ends at the `0x7b0` boundary of the object's eight-byte
aligned `.eh_frame`. The [raw final FDE](logs/dce.fde.json) and both
CFI byte strings in [links.json](links.json) are retained. Replay
requires the complete 64-byte target CFI as a prefix and checks that
the only extra bytes are exactly those four zeros in both records.
A build with exact raw CFI also passes. No text bytes are normalized
for this difference. The [full build log](build.log) and [offline replay](offline.log)
report it explicitly.

A second [independent staging](independent/links.json) rebuilt the same
Rust sources at a different path, sharing only the private Cargo cache.
It reproduced **the same three portable records** and the same
41/41, 12/12 and 22/24 results in a different PIE. At `0x3ba120`,
`0x3dba90` and `0x3d21d0` both compiler object and PIE match
**all three raw unwind records**, with no extra no-ops. The final
[FDE](independent/logs/dce.fde.json) now starts at `0x760` and still
ends at `0x7b0`. Its 64 CFI bytes are identical to #115. No field
or code from this second executable is used to fill a gap in the
first. The [complete second run](independent/build.log) includes
raw compiler decisions and checks of the original four profiles.

In the rejected projection the landing pad for the call at `+0x110`
is at `+0x1b7` instead of `+0x1ba` and the following call region
starts at `+0x1a7` instead of `+0x1aa`. This difference is independent
of FDE padding. Neither rejected helper supplies positive evidence.

## Reproduction

Run from the checkout root. The first command verifies this packet.
The next command uses the pinned node as data and the saved compiler
output. The two builds first compile all four profiles and then repeat
the DCE profile from another private source directory. Supply
the same native library directory as the previous scan build, or
leave `NATIVE_DIR` unset to build the locked native dependencies.
The Rust `llvm-tools-preview` component supplies opt, llc and llvm-dis.
The recorded runs used a warm private Cargo target with the two
native archives hashed in the build logs. After the registration
source update the library and readers were recompiled against
`registration.rs` at SHA-256
`3cdc4a8ad20f2cd0b6250d6350722d7e6736f6cebea4a2f897026f97cec2acd4`.
The script can start with a fresh target. The private projection restores
the earlier argument owner and checks the 169 pinned inputs.

```sh
p=research/work-items/RE-009-i3910-spec35
(cd "$p" && sha256sum -c --quiet MANIFEST.sha256)
python3 -B "$p/replay.py"
python3 -B research/work-items/RE-009-i3910-process-lock/project.py spec35 work/spec35-inputs
(cd work/spec35-inputs && mkdir work && \
    bash "$p/build.sh" work/i3910-spec35-fresh && \
    bash "$p/build.sh" work/i3910-spec35-repeat work/i3910-spec35-fresh)
```

The [logs directory](logs/) contains the archive and application
commands, gzip-compressed complete compiler diagnostics and raw lld
map lines at the 11 relevant addresses per build. The [map hashes](maps.log)
cover the full maps, which the build retains in each private profile
directory. Source paths, generated Rust symbol hashes, executable
addresses, padding and compiler timings can depend on the checkout.
The optional second build requires strict raw frame equality. If
its last FDE gets the four terminal no-ops it fails this stricter
comparison, even if the first four-profile check succeeds.
The published [records.json](records.json) contains only the improved
scanner. Controls reject changed operands, foreign images, incorrect
symbols, missing fields, unwind changes and an exchanged helper.

Two deeper calls from the pair at `+0x2b` and `+0x233` still
reach a 429-byte BlockBody destructor against 446 bytes at
`0x26ac2d0`. Both rejected bodies are included. The prior
[pair cleanup experiment](../RE-009-i3910-pair-cleanup/) matched
those calls in a different link with three scanner regressions.
This result therefore leaves transitive closure, whole-node linkage,
storage behavior and full-component acceptance open.
