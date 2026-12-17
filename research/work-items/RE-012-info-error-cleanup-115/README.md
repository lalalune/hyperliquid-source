# RE-012 #3921 · Shared error destruction from five Info API results

Component `info-api`, Linux x86-64 node #115, `artifacts/node/115/hl-node`
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static comparison. Can the error path from the [result cleanup packet](../RE-012-info-result-unwind-115/)
be reproduced including the out-of-line variant 352 and the dispatch tables?
Base `fe3cb2e3e6458ea72f1e93535bfaa52a2fd1c5cd` plus the
[query packet ELF reader](../RE-012-info-query-cleanup-115/census.py).
[census.json](census.json) pins the sources, raw compiler bytes, fields,
target hashes, incoming sites, FDEs, CFI programs and exception tables.

## Observations

All ranges are entire FDEs in ELF virtual addresses with exclusive ends.

| Function | Extent | Equal before placement | Fields | Equal after placement |
|---|---|---:|---:|---:|
| Outer | 0x29ec3c0..0x29ec5a8 | 449 | 12 | 488 |
| Inner | 0x29ef330..0x29ef4b4 | 362 | 8 | 388 |
| IO, already registered | 0x29eca70..0x29ecb41 | 189 | 5 | 209 |
| T, existing twin of 0x36dfe60 | 0x29f1c10..0x29f1cf2 | 210 | 4 | 226 |

All fifteen result destructors in the five families transfer to the outer
function, including 0x29e23c8, 0x29e6178, 0x29e5ff6, 0x29e3591 and 0x29e365a.
The outer dispatch loads a u16. Tables at 0x600b50 and 0x600dc0 cover tags
61..216 and 240..265 inclusive. A third at 0x600e28 covers seven inner
tags for tag 192. For 61, 200 and 392 a negative first payload word
skips release, as does zero. Tag 193 selects a nested case using the sign
of the same word. Case zero transfers to 0x29eca70 on +24. Tag 194 can
call this helper at 0x29ec57b. Its landing pad at 0x29ec58d frees 40
bytes before resuming. The third IO edge is 0x29ec548.

At tag 352 the tail at 0x29ec572 passes +16 to Inner. Its u8 dispatch uses
36 entries at 0x600f64. Tags 3 and 15 can reach T on +16 via 0x29ef478 and
0x29ef37b. Tags 21, 27, 29 and 30 test capacity at +8, tag 31 at +16.
Tag 34 tests +48 for signed minimum and zero, then dispatches on +24.
Two indirect drops share the size and alignment checks at 0x29ef43d.
Their exceptional paths converge at 0x29ef47f.

## Inference and comparison

The Rust harness reuses the MIT [RE-005 layout model](../RE-005-node115-error-drop-glue/candidate/src/tags.rs)
and its locked dependencies. It retains four separate drop roots in a binary
crate. The 842-byte inline destructor at 0x36dae30 in that packet is a
different extent. The earlier info result model produced 648 bytes for the
488-byte outer function. With this harness and the allocator in the root
module the outer extent matched but Inner, IO and T were 357, 173 and
195 bytes. The compiler called a Box drop helper from their landing pads.
Moving the allocator to its own module produced the four matching extents.
These models support the observed ownership and layout. The real Rust names,
non-owning variants and original crate partition remain uncertain.

Two clean builds reproduce [bodies.bin](bodies.bin) and the census. The two
new bodies agree at 811/876 bytes before placement. The reader uses actual
PC32, PLT32 and GOTPCREL records with S + A − P, assigning target-informed
addresses to the sections, the allocator slot 0x64df4a0 and the unwind PLT
0x63f0a50. The target RELATIVE record for that allocator slot points to
0x635de30. The PLT jump points to slot 0x64ee178 with JUMP_SLOT symbol
`_Unwind_Resume`. All 876 bytes then agree without masks. The 225 PC32 data records
are checked independently in the reverse direction from rodata to text.
Each resolves to a decoded instruction start inside its owning FDE. The
census rejects a one-byte shift, a bit change at every byte and a +1 error
in each reference for all four functions and both rodata sections. Linked
FDE programs agree after removing trailing zero padding. LSDA headers and
call-site tables agree byte for byte, with no action records referenced.

Only the outer and Inner windows are allocated here. The IO and T checks
give no new credit. Other callers share the error type. Dynamic vtables,
the code behind the allocator and unwinder, CIE equivalence, integrated
linking and component-wide scope remain open. No gate requested. Next compare the
normal query producer at 0x2a3f080.

## Reproduce

From the repository root, Linux x86-64, rustc 1.95.0 (59807616e, LLVM
22.1.2), Python 3.12.3, Capstone 5.0.7, pyelftools 0.33. Use fresh build
directories with the locked crates cached. No target or probe is executed.
See [offline.log](offline.log).

```sh
p=research/work-items/RE-012-info-error-cleanup-115
(cd "$p" && sha256sum -c MANIFEST.sha256)
cargo +1.95.0 fmt --check --manifest-path "$p/Cargo.toml"
for d in work/i5a work/i5b; do
  CARGO_TARGET_DIR="$PWD/$d" cargo +1.95.0 rustc --manifest-path "$p/Cargo.toml" -j 5 --locked --release --offline -- -C save-temps
  python3 -B "$p/census.py" "$d"
done
python3 -B -m unittest tests.test_register_census_delta tests.test_info_api_i3921_handlers_and_ownership_115
make verify catalogue-check
```
