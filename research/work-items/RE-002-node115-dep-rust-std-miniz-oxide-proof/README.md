# RE-002 #3929 · miniz_oxide in the node #115 Rust sysroot

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `ada01a7998f7d37a75afc1b06bcb7a4d156f4fbf`. Foundation dependency
`rust-std`. These are upgrades to existing windows. No new extent credit.

| node115-thinlto suffix | Rust body | Previous exact bytes | Replay exact bytes | Previously differing fields | Export offset |
|---|---|---:|---:|---|---:|
| 4758831 | copy_within | 82 | 90 | +0x1c, +0x48 | 0 |
| 475888b | slice::index::range | 75 | 83 | +0x1c, +0x37 | 90 |
| 475a225 | decompress_fast | 1068 | 1076 | +0x2de, +0x388 | 173 |

The verifier compares the earlier external-slots-link and constant-references
binary slices directly. Six four-byte operands account for all 24 differences.
The base catalogue already reports raw equality for decompress, apply_match,
transfer and init_tree. This replay measures only the three rows above.
No registry or gate changes.

## Provenance and scope

RE-002-build-provenance records a std dependency at 0.8.9.
RE-002-node115-vendor-inventory has no miniz_oxide vendor or fork row.
The two /rust/deps paths in RE-002-node115-rust-stdlib-dependency-paths
are consistent with the compiler's core.rs and output_buffer.rs records.
The installed rust-src library lock pins the registry archive to
`1fa76a2c86f704bdb222d66965fb3d63269ce38518b83cb0575fca855ebb6316`,
also used by RE-002-node115-miniz-inflate-tables. The replay uses the
hashed Rust 1.95.0 distribution rlib (see offline.log) through a minimal
backtrace consumer. It regenerates the ThinLTO object without Cargo or a
custom allocator. The probe is MIT. Upstream compiler and dependency
licenses remain unchanged. No upstream source or binary is distributed here.

## Placement and checks

* Read the actual .eh_frame entries at 0xefe824, 0xefe850 and 0xefe8d8
  from the indexed leads. Require compiler section lengths and starts
  to agree. Decode every instruction, check 49 local direct branch targets
  against instruction boundaries and check RIP references and direct calls.
* Find the unique aligned object-order 182-byte constant run at 0x7dff88,
  including the copy bounds message and distance table. Locate the separate
  32-byte constant uniquely. Require the entire 39-record Location sequence
  in .data.rel.ro at 0x6495c78 and all 39 RELATIVE path bindings.
  This places the final three slice/index.rs records together, including
  the formerly unresolved 0x6495ff0 and 0x6496008.
* Resolve the range GOT slot by its unique RELATIVE addend 0x475888b.
  Resolve memmove by GLOB_DAT name. Use the base catalogue's hash-checked
  panic_fmt, slice_index_fail and panic_bounds_check anchors for the other
  slots and apply_match at 0x475a0d7 for the direct call. The helper names
  depend on prior attribution. Apply S + A - P with A = -4 to all 16
  PC32, PLT32 and GOTPCREL fields using the corresponding section, function
  or slot address. No caller bytes select placements. No masks.
* Reject a changed Location line and independent one-bit changes to each
  of the 16 target operand copies. The captured ELF and probe never run.

These results support stock sysroot code generation for these bodies.
They cannot exclude private edits elsewhere, prove the original build
flags, identify the runtime memmove implementation or establish the full
dependency graph. The crate archive itself was not rebuilt.

## Offline replay

From repository root with rustc +1.95.0 and rust-src, Python 3.12.3,
pyelftools 0.32 and Capstone 5.0.7 on Linux AMD64, run

```sh
p=research/work-items/RE-002-node115-dep-rust-std-miniz-oxide-proof
mkdir -p work
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/verify.py" > work/miniz-replay.log
diff -u "$p/offline.log" work/miniz-replay.log
```

The verifier runs rustc -O -C lto=thin -C overflow-checks=yes -C save-temps
on probe.rs and emits work/miniz-oxide-115-linked.bin from the relocated
compiler sections for integration review. The log includes all three body
hashes, field destinations and the concatenated digest.
