# RE-002 node #115: jemalloc .data.rel.ro and .data (tikv-jemalloc-sys 0.6.1)

Part of #11390 (small dependencies, native C libraries). Dependency tag `native-libraries`, component `foundation`.

### Result

- Observation: RE-002-node115-jemalloc-source-link places all 89 live jemalloc `.data.rel.ro` input sections at
  0x64da480..0x64df248 and all 49 `.data` input sections at 0x64ffab0..0x64ffdf9, and their file bytes equal #115.
  This packet adds the pointer fields: every R_X86_64_64 field of those inputs (966 in .data.rel.ro, 53 in .data) is an
  R_X86_64_RELATIVE record in #115 whose addend equals the address the source link gives the referenced text, data or merged
  string/constant fragment. No other dynamic relocation lies in the registered runs.
- Registered: 3 data windows, 1,073 B, 79 relocation fields: the parts of the two outputs that no earlier data window covers and
  that hold input bytes (`.data.rel.ro` 0x64da480 48 B and 0x64df190 184 B; the whole `.data` run 0x64ffab0 841 B).
  The rest of `.data.rel.ro` was already registered (81 descriptor windows of RE-002 jemalloc descriptors and one
  elf-data-core window); 65 runs (928 B) between those windows are zero alignment fill with no relocation. They are listed in
  records.json `alignment_fill_runs` and checked, not registered.
- Method note: the addends compared against #115 are computed by the source link from the probe objects and the placements it
  derives (text by FDE sequence, data by file-byte comparison, merged pools by fragment search in #115 .rodata). Merged-section
  fields name the section symbol, so the fragment offset is symbol value + addend.

### Build note (host)

The box CPU reports 57-bit virtual addresses, so jemalloc configure picks LG_VADDR 57 and the probe no longer matches #115
(source link stops at "live input digest"; negative control in offline.log). `JEMALLOC_SYS_WITH_LG_VADDR=48` gives the pinned
inputs and the source link replays its committed outputs exactly. Inference: the #115 build host had 48-bit virtual addresses
(or set the same value).

### Replay

```sh
w=research/work-items/RE-002-node115-native-libs-wave2-census
u=<dir with gcc g++ ar ranlib ld of Ubuntu GCC 13.3.0-6ubuntu2~24.04.1 and ../root/usr/lib/x86_64-linux-gnu/libc_nonshared.a>
JEMALLOC_SYS_WITH_LG_VADDR=48 CC=$u/gcc CXX=$u/g++ AR=$u/ar RANLIB=$u/ranlib cargo +1.95.0 build --offline --locked --release \
  --manifest-path $w/jemalloc061-stats-prof/Cargo.toml --target-dir "$T/jem"
python3 research/work-items/RE-002-node115-jemalloc-data-sections/verify.py --jemalloc-dir "$T"/jem/release/build/tikv-jemalloc-sys-*/out --toolchain $u
python3 research/work-items/RE-002-node115-jemalloc-data-sections/verify.py   # offline: committed files against #115 and the registry
```

Not covered: jemalloc `.rodata` gaps (0xb9e110..0xb9ea40 has 396 B outside windows) and the other uncovered jemalloc .rodata
targets of the small-deps inventory; `.bss`/`.tbss` (no file bytes).
