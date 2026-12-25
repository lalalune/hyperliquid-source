# RE-002 · published Rust 1.95.0 rlib data sections in node #115

Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Issue #11390.
Read as data, never executed.

## Claim

The published Rust 1.95.0 `libstd`, `libcore` and `liballoc` rlibs and the eight crates precompiled into the std
distribution (`addr2line`, `gimli`, `hashbrown`, `memchr`, `miniz_oxide`, `object`, `rustc-demangle`, `std_detect`)
hold 688 `.data.rel.ro` input sections. 1,051 target addresses hold a byte-equal copy of one of them with every pointer
accepted. 21 of those are ambiguous (two rlib sections that name different symbols fit) and get no credit. 809 are
already registered, all with the same extent, which independently confirms those windows (703
`node115-lib-deplocation-*`, 63 `node115-core-dyn-debug-vtable-*`, 20 storage relro, 19 foundation locations,
4 others, among them the hashbrown Location at 0x641cc98 registered by evm-rpc, see the rerun note). One remaining object (0x64c3cb8, 24 B) consists only of
pointer slots, so no byte lies outside relocation fields; it is logged as `all-pointer` and not registered.
The remaining 220 objects, 6,080 B, are registered as data windows in
`research/data-windows/dep-sysroot-data-sections.json`: 210 `rust-std` (libstd 119, rustc-demangle 50, miniz_oxide 36,
gimli 3, addr2line 2; crates built into the std distribution carry the `rust-std` tag, as their registered
code windows do) and 10 `rust-core`.

What they are (libstd and libcore part): 66 are 24-byte objects with one pointer into `.rodata`, std `io::const_error!` `SimpleMessage`s
("failed to write whole buffer", ...) and `Location`s of crates built into libstd (`/rust/deps/addr2line-0.25.1`,
`gimli-0.32.3`); 47 are 32-byte one-method vtables (`bool`, `io::ErrorKind`, `TryFromIntError`, `c_void`, `&T` Debug
and Display); the rest are `Adapter<T>` fmt::Write vtables for `Cursor<&mut [u8]>`, `Vec<u8>`, `StdoutLock`,
`StderrLock` and the raw stderr, core `DisplayBuffer` fmt::Write vtables, `Once` closure vtables and panic payload vtables.
The other 91 come from the precompiled std dependencies: 80 `Location`s naming `/rust/deps/rustc-demangle-0.1.27`
(39), `miniz_oxide-0.8.9` (36), `gimli-0.32.3` (3) and `addr2line-0.25.1` (2), and 11 one-method
vtables in rustc-demangle (`ParseIntError` and `IntErrorKind` Debug, `&u8` Debug).

Rerun note (2026-12-23): the first landed version also registered 0x641cc98 (24 B, a `hashbrown-0.16.1` Location),
which `dep-evm-rpc-harness-data.json` registered at the same time, so that extent was counted twice. This version
skips it as already registered. Rows in the `*vaults-relro*` shards are ignored by that check (`WITHDRAWN` in the
script), because their owner is withdrawing every vaults-relro row that doubles a library window.

## Method

- `--extract LIBDIR` reads the eleven rlibs (digests in [sections.json](sections.json)) and writes every `.data.rel.ro`
  section with its relocations, the first 256 bytes each relocation points at in the rlib, and the body and
  relocation offsets of every rlib function a section points at. [sections.bin](sections.bin) holds the section bytes.
- `--write` (and the check run without flags) compares against the target: same length; dynamic relocations exactly at
  the section relocation offsets, all `R_X86_64_RELATIVE`; every byte equal, including the zero pointer words. Each
  pointer must be accepted, recorded per slot in [records.json](records.json):
  - sym (107 slots): the addend starts a registered window whose label names the relocation symbol;
  - body (3 slots): the addend holds the rlib function body outside its relocation fields, at least 32 unmasked bytes;
  - bytes (147 slots): a pointer into rlib `.rodata`/`.data` whose target bytes equal the rlib bytes (at least 16).
- A first run that accepted short bodies matched one 32-byte vtable to five different `&T as Debug` sections (9-byte
  forwarders); the 32-byte floor and the ambiguity rule remove that. The log lists the 21 ambiguous addresses.

## Limits

- The pointer addends are read from the target `.rela.dyn`; the windows confirm layout and targets, not a link.
- "sym" relies on the label of an already registered window; a wrong label there would carry over. The 772
  same-extent agreements are a consistency check, not independent proof of those labels.
- Component: the component of the registered function whose RIP-relative LEA loads the object, `foundation` when users
  span components or none is registered. A default, not evidence.
- The check run rereads the registry; a later registration that covers one of these objects changes the output.
- Unknown: the 256 rlib sections (of 688; 432 have an accepted copy) with no accepted target copy (unused by the node, or pointers to unregistered code).

## Reproduce

```sh
P=research/work-items/RE-002-node115-sysroot-data-sections
(cd $P && sha256sum -c MANIFEST.sha256)
python3 $P/sysdata.py --extract "$(rustc +1.95.0 --print sysroot)/lib/rustlib/x86_64-unknown-linux-gnu/lib" && git diff --exit-code $P
python3 $P/sysdata.py
python3 tools/run_tests.py --only tests/test_node115_sysroot_data_sections.py
```
