# RE-002 #3929 · Does the keyed refresh allocator build match #115?

Foundation / vendored-crates, with one risk caller. Linux x86-64
`artifacts/node/115/hl-node` SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base revision `3ec973d625a1aced38545d4d46000651ed099323`.

**The checked-in default graph fails at the native boundary.** All three
builds of the actual Rust caller yield the same unplaced 350 bytes and
the same five relocation roles. Only stats plus profiling among these
builds accounts for both named configuration getters and the sized free.

## Observations

The [caller crate](../../../src/node115-risk-spot-keyed-refresh/Cargo.toml)
patches crates.io to local paths. Its main.rs selects the global Jemalloc.
The wrapper's GlobalAlloc::dealloc calls ffi::sdallocx with layout-derived
flags. Cargo's default feature chain reaches background_threads_runtime_support.
The sys build.rs chooses the _rjem_ prefix here and forwards the profiling
and stats choices to configure. The replay reads the actual generated C
definitions and PIC objects. It compares every regular vendor file against
the two cached public crate archives pinned in verify.py, excluding the added
Cargo checksum metadata. All 17 wrapper and 480 sys files agree. Only
jemalloc/.gitignore and jemalloc/.gitattributes are absent. The sys archive
records VCS df5934f67d7b462b431f7fe9658952178c2bf2f4, distinct from the
bundled C revision e13ca993e8ccb9ba9847cc330696e02839f328f7. No local
source fork was observed for these inputs. The [inventory](../RE-002-node115-vendor-inventory/)
has no jemalloc crate lead and the [build record](../RE-002-build-provenance/)
reports a version string. Neither identifies the original Cargo graph.

| Wrapper features added | config.prof | config.stats | sdallocx bytes | Page test |
|---|---|---|---:|---|
| none | false | false | 152 | absent |
| stats | false | true | 152 | absent |
| stats, profiling | true | true | 165 | present |
| #115 | true | true | 165 | present |

The [named controls](../RE-002-node115-jemalloc-config-controls/) at
0x63783f0 and 0x6377dc0 each span 126 bytes. In each disabled case bytes
38 and 60 are zero where #115 has one. Enabled cases agree throughout
after accounting for the PLT32 call at field 122 to __stack_chk_fail.
The default and stats-only sized frees are byte-identical including their
relocation descriptions. Stats alone cannot explain the difference.

At 0x3bfa143 the caller reads the residual map word at +0x4d0. NEG and
JNO distinguish the signed minimum sentinel. On the ordinary path JAE
skips zero (NEG clears carry for zero). For a nonzero capacity the load
at +0x4d8 supplies RDI, shift and LEA give RSI = 24 × capacity, EDX = 0.
The call at 0x3bfa1ac uses the unique .got RELATIVE slot for the native
entry, 0x64df4a0. At 0x635de30 sizes above 4096, nonzero flags or a
pointer with low 12 bits zero reach 0x635ded0 and tail-jump to 0x635c6d0.
Thus for valid small-form layouts 170 entries (4080 bytes) can pass the
size check, 171 (4104) cannot, and page alignment diverts even the former.
Other TLS/cache checks still apply. This follows jemalloc/src/jemalloc.c
je_sdallocx, free_fastpath and free_fastpath_nonfast_aligned with check_prof
true. It establishes compiled support, not runtime sampling.

## Comparison and limits

[Offline output](offline.log) retains distinct object hex, hashes, ELF fields
(offset, type, symbol role, addend), and recomputed raw offsets. verify.py
checks the indexed PC-relative FDE headers in .eh_frame and catalogue body
hashes. It compares literal intervals and predicted fields separately without
patching code or ignoring bytes. The [native placement](../RE-002-node115-jemalloc-source-link/)
is selected by fresh object hash. Its two MOV to LEA relaxations, GOTTPOFF
to immediate TLS offset −4264 and PLT32 tail explain 19 differences
(146/165 raw equal). This reuses the prior data and TLS placements.

Coordinator candidate for conditional placement review is
`node115-risk-spot-keyed-refresh-3bfa110`, 332/350 raw equal. All 18
differences fall in five predicted fields. The GOT edge and _Unwind_Resume
PLT stub follow from ELF relocations independently of caller operands.
The other three PLT32 fields depend on existing catalogue peer assignments
for the signed split, dying_next and Rayon callback listed in offline.log.
These are explicit assumptions, including the mapping of the reconstruction's
opaque rebuild_keyed to the split. Multiple similar split bodies exist.
No uniqueness claim, new raw coverage, gate update, exact production wrapper
version, private fork exclusion, runtime or whole-node equivalence follows.
The [earlier caller proof](../RE-007-node115-risk-spot-keyed-refresh/)
excluded the callee comparison.

## Offline replay from repository root

Use rustc +1.95.0 (59807616e), Ubuntu GCC 13.3.0, binutils 2.42,
Python 3 with pyelftools 0.32 and Capstone 5.0.7, the indexed FDE TSV and
the two .crate archives in Cargo's registry cache. The verifier builds the
locked release crate three times sequentially with ThinLTO, overflow checks,
opt-level 3, RUSTFLAGS="-C save-temps", --offline and -j2 in ignored
work/{base,stats,both}. No captured or rebuilt node runs. Cargo warnings
go to stderr. One initial combined build timed out during Rust compilation.
Resuming the same build succeeded. The controls flip the native JE opcode
and the caller GOT displacement separately after digest validation.

```sh
set -e
P=research/work-items/RE-002-node115-local23-tikv-jemalloc-sys-proof
make doctor
make verify
python3 "$P/verify.py" >work/local23.log
cmp work/local23.log "$P/offline.log"
(cd "$P" && sha256sum -c MANIFEST.sha256)
```

Only this README, verifier, offline log and relative manifest are added.
Baseline doctor and verify passed. The focused replay, corruption checks,
log comparison, manifest and staged diff checks are the packet tests.
