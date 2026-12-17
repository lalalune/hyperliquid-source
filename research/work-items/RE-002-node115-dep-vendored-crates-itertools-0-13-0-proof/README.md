# RE-002 #3929 • itertools 0.13.0 in the #115 FilterMap caller

Linux x86-64 node #115 only, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static observation and licensed source replay. No target execution.

## Evidence

The vendor inventory reports one file and one in-line coordinate.
RE-002-build-provenance records the directory version and rustc 1.95.0.
The ELF .comment agrees (59807616e, LLD 22.1.2). The new result connects
that coordinate to both unequal-length paths of one native iterator.

The .eh_frame PC-relative FDE at 0x13ca0b8 spans [0x5c265a0,0x5c29b36).
Its entry at +0x19 and retry at 0x5c2660e test the first cursor against
its end at RSI+8. The second pair of fields is at RSI+16 and RSI+24.
The table gives cursor changes in bytes before the indicated continuation.

| First available | Second available | First | Second | Destination |
|---|---|---:|---:|---|
| yes | yes | 72 | 136 | 0x5c2663b, nonzero byte at second+128 triggers retry at 0x5c2665b |
| yes | no | 72 | 0 | JE at 0x5c2662a directly to panic |
| no | yes | 0 | 136 | JNE at 0x5c29a54 via 0x5c29ae7 to panic |
| no | no | 0 | 0 | 0x5c29a5a writes result tag 2 at output+64 |

The 89-byte Rust probe instantiates public ZipEq::next with slice iterators
over stride-sized arrays. Five cursor blocks match with explicit local register
substitutions and edge mapping in verify.py. The probe returns a pair or None
directly and adds a stack push before panic. The caller continues into filtering.
Element types and the meaning of the filter byte remain inferred.

At 0x5c29af1 the 25-byte panic sequence matches the Wave 5 object slice
exactly in the probe. Linked bytes agree at 15/25 positions, including all
13 outside the three four-byte displacements. Each object addend is -4.

| Offset | Object relocation | Linked destination and independent check |
|---|---|---|
| 3 | PC32 | RDI points to 0x9425a0, all 65 diagnostic bytes match the object, ESI supplies 65 |
| 10 | PC32 | RDX points to 0x64c0178, RELATIVE to 0x44610d, path length 73 vs probe 18, same suffix and 49:17 |
| 21 | GOTPCREL | indirect call at 0x5c29b04 through 0x64e0d10, RELATIVE to 0x5c75b60, same begin_panic symbol as the raw-equal 32-byte std catalogue helper |

The helper name comes from the catalogue and probe relocation, not a target
symbol. The helper's downstream call and other caller relocations remain outside
this check. Wave 5 census and bodies.bin reproduce 193 raw differences inside
232 masked bytes, zero outside. The existing node115-rust-vendor-w5-rust-core-5c265a0
window already covers all 13,718 bytes. Coordinator candidate for attribution
only, zero additional registered bytes or gates.

## Provenance and limits

The MIT OR Apache-2.0 archive checksum in offline.log agrees with both
RE-002-node115-vendor-inventory/archive-checksums.json and Wave 5
w5_evm_alloy_revm41/Cargo.lock. The latter also contains itertools 0.10.5
and either 1.19.0. The 0.13.0 manifest requests either 1.0 without default
features. Only the two unmodified modules zip_eq_impl.rs and size_hint.rs
are needed here. No replacement Cargo graph.

Wave 5 attributes FilterMap::next to a revm_precompile CGU. Its locked
ark-ec 0.5.0 archive (SHA-256
43d68f2d516162846c1238e755a7c4d131b892b70cc70c471a8e3ca3ed818fce)
has zip_eq followed by filter_map in src/models/bn/mod.rs:57 and also
bls12 and bw6. This is a plausible integration route only. The inventory
lists revm-precompile among forks. Neither exact private caller source,
local changes elsewhere in itertools, target lock/features, LTO settings
nor whole-crate identity can be recovered from this comparison.

## Offline replay

From the repository root with work/ present, stage the public archive from
https://static.crates.io/crates/itertools/itertools-0.13.0.crate as work/it.crate.
The verifier checks its SHA-256 before reading modules. The optional ark-ec
source inspection above is independent of the replay.

```sh
P=research/work-items/RE-002-node115-dep-vendored-crates-itertools-0-13-0-proof
python3 "$P/verify.py" work/it.crate >work/it.replay
diff -u "$P/offline.log" work/it.replay
(cd "$P" && sha256sum -c MANIFEST.sha256)
```

Omit the archive argument for target-only checks. Both modes reject a
flipped conditional opcode and a shifted GOT target in memory after digest
verification. The log records compiler flags, object bytes and raw differences.
