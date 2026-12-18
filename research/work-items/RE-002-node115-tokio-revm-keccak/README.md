# RE-002 #3929 · KECCAK256 instruction handlers

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

## Complete sections and outstanding bytes

Three independent compiler symbols reproduce 2,356 of 2,534 raw bytes.
All 2,354 bytes outside the compiler's relocation fields agree. Of the
180 bytes in the fields, two happen to agree. Every one of the 45
four-byte displacements remains unresolved. No full function is exact.

| Target FDE | Table bases | Raw | Literals | Alternate length |
| --- | --- | --- | --- | --- |
| `0x29982d0` | `0x6441210`, `0x6441f00` | 790/850 | 790/790 | 599 |
| `0x43346f0` | `0x6485ef8`, `0x6486c60` | 783/842 | 782/782 | 598 |
| `0x4f061f0` | `0x649eea0` | 783/842 | 782/782 | 598 |

The [comparison](compare.py) locates the tables with 64 distinct
complete PUSH, DUP and SWAP functions and verifies four source positions
per table using the [control reader](../RE-002-node115-tokio-revm-control-raw/compare.py).
All 256 entries point to FDE starts. Slot 32 uniquely selects its handler
in each table. [Original code](bodies.bin) comes from three separate
unlinked ThinLTO sections. The [comparison records](records.json)
contain the unmasked differences, source records, compiler fields and
negative controls. No native operand is used to construct an input.

## Release evidence

The [crate version join](../RE-001-i11387-r6w13-crate-version-join/measurements.json)
at commit `16eb5765199a1e4c7f97a99821a86bae94d08f4d` records a missing
version for keccak-asm. All three handlers reference that same
`src/state.rs` location at line 113, column 40 through descriptor
`0x63f6008` and path `0x43fdc1`. The 0.1.8 objects independently contain
that position. Each also agrees on three revm-interpreter path suffixes
and positions.

The published keccak-asm 0.1.5 through 0.1.8 archives have identical
`src/state.rs`, `src/macros.rs` and `src/lib.rs`. Only the 0.1.8 and
0.1.9 pairs of keccak-asm and sha3-asm were built. With 0.1.9 the
subtraction moves to line 119, column 40 and the three lengths change
as shown. The control handlers call three digest_const helpers and one
digest_dyn helper instead of the two direct absorb calls and one squeeze
call. This narrows the compatible implementation. It does not identify
the exact Rust or assembly crate releases, fork, host types or features.

The checker replays both previously preserved 1,613-byte
[native comparisons](../RE-002-node115-keccak-version-compare/) against
the target. Both native copies agree, including absorb at `0x633a380`
and squeeze at `0x633a460`. Native calls through `0x64df7c8` and
`0x64df7d0` reach those bodies. Other edges identify memcpy, memset,
unwind and panic paths. At `0x45244c0` the resize_memory_cold helper
agrees on 378/414 raw bytes, including all bytes outside nine fields.
These are observations only. Helpers, imports and placements receive
no new credit.

## Offline reproduction

Use Rust 1.95.0, cc, GNU ld and readelf, Python 3.12+, pyelftools 0.33
and Capstone 5.0.7. Prepopulate the Cargo cache for the two lockfiles.
Set `c` to a local directory containing the eight crates.io release
archives named and SHA-256 pinned in [build.py](build.py). The exact
archive names also appear in [records.json](records.json). No private
node build inputs are required.

```bash
set -eu
p=research/work-items/RE-002-node115-tokio-revm-keccak
b=$(mktemp -d "$PWD/work/revm-keccak.XXXXXXXX")
for k in first second; do
  python3 -B "$p/build.py" --archives "$c" --target-dir "$b/$k"
  python3 -B "$p/compare.py" --target-dir "$b/$k"
done
diff -qr "$b/first" "$b/second"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

[table.rs](table.rs) uses the public REVM 41.0.0 instruction table and
a forwarding context with EmptyDB. The boxed case uses one codegen unit.
The borrowed and pinned variants use 16. These latter two symbols have
identical code and their assignment is interchangeable. The
[linker wrapper](capture.py) retains original compiler objects. GNU
ld with `-r` collects the cross-object reference graph. No generated
program or captured node is executed.

The [paired run](offline.log) verified identical objects in two clean
roots. The checker verifies deterministic code and comparison records by
default. Add `--strict-local` to require the original [build metadata](local.json)
including object and linked executable digests. Absolute Cargo source
paths and host tools can change these build-specific digests.

Upstream licenses are retained for [REVM](REVM-LICENSE-MIT),
[Rust](RUST-LICENSE-MIT), [ruint](RUINT-LICENSE-MIT),
[keccak-asm](KECCAK-ASM-LICENSE) and
[alloy-primitives by Alloy Contributors](ALLOY-LICENSE-APACHE).
