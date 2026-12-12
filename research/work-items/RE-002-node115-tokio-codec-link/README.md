# RE-002 · Node 115 length-delimited decoder

For the Linux x86-64 node with SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`,
this static source comparison resolves eight complete FDEs and 1,515 bytes.
The 1,348-byte Decoder::decode upgrades node115-thinlto-5cff0b0. Seven
additional FDEs account for 167 bytes. An existing 421-byte formatter
also reproduces through this build and receives no new credit.

The six consecutive methods at `[0x5cfeee0,0x5cff6a0)` reproduce all
1,984 bytes including 65 bytes of linker padding. That separate image
has SHA-256 `2879cb46c23253d54b51dc087257651fbb4c6413e1c22accada8046567342a08`.
The 14-byte TypeId method at 0x5cfeed0 stays open. Its source constant
does not occur in .rodata. No target or probe execution was involved.

## Method

The [probe](probe/src/main.rs) retains the tokio-util 0.7.11 decoder with
bytes 1.11.1, tokio 1.44.2 and tikv-jemallocator 0.6.0. The lock was pruned
by Cargo from the [sv1 seed](../RE-002-node115-thinlto-std-vendor-census/sv1/Cargo.lock).
The unmodified crate archives supply [tokio-util](TOKIO-UTIL-LICENSE)
and [bytes](BYTES-LICENSE) under their respective licenses. Rust library
code retains the upstream MIT or Apache-2.0 terms. The probe is independent
evidence of code generation, with no historical graph or deployment claim.

* Starting from the target FDE sequence, post-ThinLTO section order and
  alignment in units 06, 07 and 10 place ten complete functions. Each
  has the required size and matches the section outside its relocation
  fields. Seven methods in the sequence belong to the error interface and
  its display implementations. Short null returns and the one-byte
  provide stub require additional vtable evidence.
* Two adjacent vtables and six source locations form one unique 264-byte
  block in .data.rel.ro. All nine vtable RELATIVE pointers agree with
  the inferred code and nested Display table. The five emitted
  location records use the compiler's original coordinates and node
  vendor path lengths. The additional location between them identifies
  the parenthesized multiplication in the Builder at line 1047, column
  49. Two further BytesMut locations are unique by full path and complete
  coordinates. Every location pointer and source coordinate is checked.
* The non-merged literal sequence from the same two units occurs once
  across 130 bytes. It chooses the correct one of 31 copies of the
  default description. The merged formatting literal is unique separately.
  External helpers are constrained by complete source shapes and GOT
  or direct-call linkage. A subtraction panic helper has two possible
  shapes. Its complete link using the independent message literal and
  panic function picks one. For the allocator and std destructor, the
  [earlier proof](../RE-002-node115-openssl-io-link/README.md) supplies
  placement witnesses. The [formatter witnesses](../RE-002-node115-url-text-link/README.md)
  supply the decimal and hexadecimal tables.
* The [linker](rebuild.py) evaluates each source relocation and compares
  the entire linked FDE with zero masks, using all 47 fields of the eight
  newly verified records. One-at-a-time shifts of every destination and
  one-bit corruptions of the three field-free methods all failed. Six
  additional controls for the existing formatter also failed. See the
  [per-field hashes and placement evidence](linked-comparison.json)
  and [offline build and comparison output](offline.log).

## Reproduction

Use Rust 1.95.0, pyelftools 0.33, GNU as and a local Cargo registry with
the pinned source archives available. Run from the repository root.

```sh
p=research/work-items/RE-002-node115-tokio-codec-link
d="$(mktemp -d)"
cache="${CARGO_HOME:-$HOME/.cargo}/registry/cache/index.crates.io-1949cf8c6b5b557f"
export CARGO_TARGET_DIR="$d/target" CARGO_BUILD_JOBS=2
git show c9023db81f3f540d9cb3966eb5583151779be133:research/byte-windows.json > "$d/base.json"
bash "$p/compile.sh"
python3 -B "$p/rebuild.py" --cache "$cache" --registry "$d/base.json" --target-dir "$CARGO_TARGET_DIR"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

This result covers bounded code and linker alignment only. It leaves
the unresolved TypeId, the rest of the crate graph, runtime behavior
and whole-ELF equivalence open.
