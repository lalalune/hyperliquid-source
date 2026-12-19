# RE-001 #3929 — Which cleanup does the JSON pair reader call?

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference f8b2d5e869. Foundation allocation, rust-core dependency.
Static comparison only. All addresses are ELF virtual addresses.

## Evidence

Model 99 of RE-002-node115-elf-json-small-map compares against the
entire 1809-byte FDE at 0x2d69d40. Its four Result cleanup calls at
0x2d6a411, 0x2d6a420, 0x2d6a42f and 0x2d6a43e resolve to the same
FDE [0x2df3bf0,0x2df3d1e), LSDA 0x2858dc. Its first word selects
a tree on signed minimum and an error on signed minimum plus one.
Other values serve as the ring capacity. Both normal and exceptional
paths multiply the capacity by 96 before freeing the allocation.

Rust 1.95.0 (59807616e) produces a complete 302-byte drop_in_place
for Result of the hybrid map and serde_json::Error. The probe reuses
the MIT allocator and io::Error retention code and locked manifest
from RE-001-node115-foundation-smallmap-result-drops. The two consumers
per container follow RE-001-i3906-foundation-l1map-drops-wave2. The
24-byte key plus three vectors is a layout representative. Replacing
the vectors with strings preserves the unlinked body. Count one extent.

276/302 raw bytes agree. All 274 bytes outside seven four-byte RELA
fields agree. At decimal offsets 82, 249 and 290 the target reaches
the sized-free slot 0x64df4a0. The other fields resolve to deque
cleanup 0x24fc670 (+157), consuming iterator cleanup 0x24829f0
(+205), io::Error cleanup 0x2df7230 (+224) and _Unwind_Resume PLT
0x63f0a50 (+298). These are observed destinations. comparison.json
retains both model sizes and the target bytes, with the compiler
output in bodies.bin. Range, CIE, CFA program and exception table
agree under tools/unwind_compare_115.py normalization.

## Limits and controls

Increasing the vector model's key by eight bytes gives 294 bytes.
The 32-byte key and two nested maps suggested by the registered
helper symbols give 198 bytes with outlined tree cleanup. The
successful vector model's two container callees measure 321 and
193 bytes versus 294 and 1920 in #115. Neither the payload types
nor transitive helper equivalence follow from this match. The
comparator rejects each single low-bit change, including relocation
changes by checking destinations. Shortening the FDE fails as well.
No helper, allocator, whole-program or gate claim. Next isolate the
inlining of BTreeMap destruction for the nested payload.

## Reproduce from the repository root

Use fresh work directories, the local Cargo cache, rustfmt and
rustc 1.95.0. build.sh compiles objects only, with ThinLTO, 16 CGUs,
optimization level 3 and overflow checks.

```sh
d=research/work-items/RE-001-node115-json-row96
bash "$d/build.sh" work/json96-a
bash "$d/build.sh" work/json96-b
python3 "$d/check.py" work/json96-a work/json96-b | diff -u "$d/offline.log" -
(cd "$d" && sha256sum -c MANIFEST.sha256)
```

For registration append `--register` to the checker arguments and run
`make catalogue`. No captured program runs.
