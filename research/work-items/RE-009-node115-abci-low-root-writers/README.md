# RE-009 #3923 · State-root leaf writers

Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `44021b4547a77789dbe78e88ca2501a922a83020`. This packet tests the
byte streams emitted by the ABCI leaf visitors. It adds 19 disjoint
FDEs from nine Rust functions or monomorphizations, all below 0x3d6b420.
The 432-byte std fallback is a destination witness only. No gate change.

## Observations

The [vtg record](../RE-009-node115-vtg-record-root/README.md) descriptor
at ELF VA 0x64a61d8 stores size 24 and alignment 8. Its relative relocation
at +24 resolves to 0x141b610. The visitor checks the first word of the
destination for the leaf niche (overflow in 0 minus the word, hence only
0x8000000000000000). A branch returns AL=0 without writing. On a leaf,
0x141b627 passes the writer from +8 and the input pointer and byte count
from +8 and +16 to 0x141a8c0. The identical call at 0x141bee7 reaches
the same function. The callee writes LE64(length) and then the bytes.
An empty string contributes eight zero bytes. The visitor returns AL=4.

| Source operation | #115 FDE starts (hex) | Bytes each |
| --- | --- | ---: |
| 1 byte | 1419620, 1419d40, 141b650, 141b700 | 171 |
| 4 bytes | 1419c90, 141b470, 141bd00 | 166 |
| 8 bytes | 14199b0, 141b3c0 | 169 |
| 16 bytes | 141ba80 | 180 |
| 20 bytes | 141b9b0 | 194 |
| 32 bytes | 141b530, 141b7c0, 141bb50, 141bc20 | 198 |
| Scalar double, bit preserving | 1419900 | 172 |
| Length and payload | 141a8c0 | 311 |
| Owned byte sequence visitor | 141b610, 141bed0 | 35 |

The fixed writes omit the prefix. They take the inline path only when
capacity minus length strictly exceeds the width. The [fallback](../RE-009-node115-root-buffer-fallback/README.md)
at 0x141adb0 accepts exact remaining space without an immediate flush if
the input is smaller than capacity. The diagnostic uses the same format
at 0x44a79d on every error path. Each writer reports a write error to
stderr, drops the error and continues. Whether the BLAKE3 sink can
actually return an I/O error is a separate question.

## Implementation and comparison

`writers.rs` implements these operations over a recursive branch or boxed
leaf. `digest.rs` instantiates the buffered writer over the repository's
`node115-abci-blake3` implementation in the library crate. Instantiation
only in the binary produced direct calls and a 309-byte length helper,
two bytes short. A library instantiation produced the indirect calls in
#115. Fixed arrays model stored bytes. Original type names, distinct
input alignments, text validity and the names of unused error variants
cannot be established by this match.

`verify.py` checks both .eh_frame ranges and source symbol sizes, then
extracts unmodified linked bytes into `bodies.bin` once per source body.
`records.json` retains raw difference offsets, FDE VAs, references,
source .rela.text fields and both decoded destinations. #115 is stripped.
The verifier infers each target kind from the instruction, checks it
against the source ELF relocation and follows GOT and PLT relocations.
It checks section-symbol addends for direct edges, exact format bytes,
and all destinations for each repeated body. No operands are placed.

* 3,239 bytes compared, 2,713 raw-equal positions, 146 four-byte
  fields, 2,655/2,655 other bytes equal. Zero raw-equal whole bodies.
* Slot 0x64df4a8 reaches 0x141adb0. Its 372 unmasked bytes match the
  compiled BufWriter write_all_cold. Its 15 fields include the BLAKE3
  update edge, the buffered-write failure message, and two Rust source
  locations checked through relocated pointers, lengths, lines and columns.
* The existing dependency registry identifies 0x141ab00 as I/O error
  drop glue, 0x5ca84b0 as Display for that error, 0x1680cab as cleanup
  panic and 0x160b3a0 as BLAKE3 update. The [stdio comparison](../RE-002-node115-stdio-capture-routing-source/README.md)
  distinguishes stderr at 0x5c9b900. The two imports memcpy and
  _Unwind_Resume resolve through their dynamic symbols.
* 349 rejected controls on the registered rows and 33 on the fallback.
  Each comparison rejects a changed opcode, shorter build, wrong relocation
  class and a one-bit redirect on each side of every field. The unit
  tests separately reject changed format data and check registration.

## Reproduce

From repository root on Linux x86-64 with rustc 1.95.0 (59807616e),
Cargo, C build tools for the vendored jemallocator, Python 3.12.3,
Capstone 5.0.7 and pyelftools 0.33, run

```sh
p=research/work-items/RE-009-node115-abci-low-root-writers
python3 "$p/verify.py"
python3 -m unittest -v tests/test_abci_low_root_writers_115.py
CARGO_HOME="$(mktemp -d)" CARGO_TARGET_DIR="$PWD/work/probe" cargo test --offline --locked --manifest-path "$p/Cargo.toml"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

The verifier creates two separate empty Cargo homes and target directories.
The manifest pins edition 2021, opt-level 3, checked overflow, ThinLTO,
16 CGUs and tikv-jemallocator 0.6.0. Linker options preserve relocations
and disable relaxation. Both complete probe ELFs had SHA-256
`e1c9d88ce6be9b81ded96ccbe938f00cd69ec2e6fe315c06ee35275140f20919`.
Only the reconstructed Rust tests execute. See `offline.log` for output.

## Limits

The destination bindings establish the operations reached, with no claim
of transitive code identity. For example, the compiled I/O error drop
is 170 bytes versus 206 in #115. The BLAKE3 implementations differ
internally. Vtable ownership outside the cited descriptors, allocation,
unwind metadata and the whole ABCI census remain open. The 64-byte
visitor at 0x141b8a0 remains unmatched (234 bytes for a single array and
236 for two concatenated halves versus 252). Next check how its input
is copied before the leaf guard.

## Linked replay

The current source comparison uses the BLAKE3 layout in 47de09e9d8
(merged base 95076ce19a). The verifier requires two byte-identical
fresh ELFs per checkout. A separate checkout of the original writer
probe also produced identical pairs locally, but changing checkout paths
changed symbol hashes, section addresses and linked displacements. The
first raw-only replay failed there. Rebuilding after the BLAKE3 layout
change also moved calls.

Replay checks the committed bytes against the manifest and original
raw differences. Fresh builds must independently pass the full target
comparison, with identical kinds, offsets, target slots, destinations,
literal values and roles. Only the recorded four-byte relocation fields
can vary between recorded and fresh bodies. The verifier reports whether
those linked bytes are identical and never copies operands between builds.
