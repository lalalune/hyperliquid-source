# RE-002 · published Rust 1.95.0 rlib constant sections in node #115

Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Issue #11390.
Read as data, never executed. Companion of RE-002-node115-sysroot-data-sections, which covers `.data.rel.ro`.

## Claim

The published Rust 1.95.0 `libstd`, `libcore` and `liballoc` rlibs hold 204 `.rodata` input sections of at least
32 bytes that carry no relocations and are not mergeable string pools. 40 of them, 3,969 B, occur exactly once in
the target `.rodata`, at their alignment, outside any registered data window. They are registered as data windows in
`research/data-windows/dep-sysroot-rodata-sections.json`: 18 from libcore (`rust-core`), 22 from libstd (`rust-std`).
Examples: core `flt2dec::strategy::grisu::CACHED_POW10` (1,296 B), `unicode_data::white_space::WHITESPACE_MAP`
(256 B), and std and core message constants. 71 further unique sections are already registered (among them the core
unicode and `dec2flt` tables) and get no credit. 31 occur more than once and 62 not at all; both are left out.

## Method

- `--extract LIBDIR` reads the three rlibs (digests in [rodata.json](rodata.json)) and writes the qualifying sections
  to [rodata.bin](rodata.bin).
- `--write` (and the check run without flags) searches each section in the target `.rodata` and keeps it when the
  bytes occur exactly once, the address is a multiple of the section alignment and the extent overlaps no registered
  data window. [offline.log](offline.log) lists every match, every repeated section and every registered one.

## Limits

- Uniqueness of a byte string of at least 32 bytes is the evidence of placement; a section with no reference in code
  (users 0 in [records.json](records.json)) is still placed by its bytes alone.
- Component: the component of the registered function whose RIP-relative LEA loads the address, `foundation` when users
  span components or none is registered. A default, not evidence.
- The check run rereads the registry; a later registration that covers one of these sections changes the output.

## Reproduce

```sh
P=research/work-items/RE-002-node115-sysroot-rodata-sections
(cd $P && sha256sum -c MANIFEST.sha256)
python3 $P/sysro.py --extract "$(rustc +1.95.0 --print sysroot)/lib/rustlib/x86_64-unknown-linux-gnu/lib" && git diff --exit-code $P
python3 $P/sysro.py
python3 tools/run_tests.py --only tests/test_node115_sysroot_rodata_sections.py
```
