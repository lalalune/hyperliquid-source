# RE-005-node115-serialization-enum3-size-encode: 0x2e374e0 (192 B) SizeWriter encode of a 3-variant enum behind a reference, relocation-qualified

- Component: `serialization` (#3929)
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Toolchain: `rustc +1.95.0`, `--edition=2021 -Copt-level=3 -Coverflow-checks=yes -Csymbol-mangling-version=v0 -Crelocation-model=pie --emit=obj`, plus the comparison flag `-Zinline-mir-hint-threshold=0` (`RUSTC_BOOTSTRAP=1`)
- Claim status: observation. One complete `.eh_frame` FDE is reproduced at relocation-qualified compiled-byte identity. No `identity` gate change.

## Observation (from `offline.log`)

- `0x2e374e0..0x2e375a0` (192 B, exact FDE extent): the compiled `<R as Encode>::encode::<EncoderImpl<SizeWriter, Configuration>>` from `harness/enum3.rs` is 192 B. 0 bytes differ outside its 4 relocation fields, and 176/192 bytes are raw-equal unlinked.
- The relocation fields are 2 PLT32 calls (+90, +117), 1 PC32 (+182, the panic `Location` of the `bytes_written` overflow check) and 1 GOTPCREL (+188, the add-overflow panic). In the target both calls land on `0x29360e0`, which is registered as `node115-w2-thinlto-29360e0` (bincode 2.0.1 `varint_encode_u64`). The PC32 field encodes `0x6440bd8` and the GOTPCREL field encodes `0x64df520`.
- Data destinations, verified by `data_destinations.py` (logged): `0x6440bd8` is a `core::panic::Location` whose file is `z_forks/bincode-fork/src/enc/write.rs`, line 78, column 9. That is the `self.bytes_written += bytes.len()` position in the `SizeWriter::write` of published bincode 2.0.1 `src/enc/write.rs`, so the node's fork keeps that file's line layout. The GOT slot `0x64df520` holds a RELATIVE pointer to `0x1681da0`, registered as `node115-std-1681da0` (rust-core `core::num::overflow_panic::add`). An earlier version of this README named it `panic_const_add_overflow`; the registered name is `overflow_panic::add`.
- Negatives (`rebuild.py --negatives`, logged): the same source with default MIR inlining compiles to 184 B (50/192 bytes equal at the same offset). A two-variant enum with the comparison flag compiles to 169 B (12/192 bytes equal). Neither reproduces the window.

## Credit status: conditioned on a comparison flag

The 192 B are relocation-qualified only with `-Zinline-mir-hint-threshold=0` (`RUSTC_BOOTSTRAP=1`). That flag is not part of the recorded #115 build configuration. The registry window therefore carries `toolchain_condition`, and the match must not be read as proof that this source, built the way #115 was built, gives these bytes. Logged attempts without the flag:

- `rebuild.py --negatives`: the same source with default MIR inlining, 184 B, 50/192 bytes equal at the same offset.
- `negatives/compare_upstream.py`: published bincode 2.0.1 with `#[derive(Encode)]` and a cargo ThinLTO release profile (opt-level 3, overflow checks, 16 codegen units), no `-Z` flag. The result has 53 instructions against the target's 57 and 30 differing normalised lines. The encoder's `SizeWriter` sits at `+0` (the target reads `[rdx+0x10]`), and the `Result<(), EncodeError>` tag is compared as a dword (the target compares a qword). Upstream bincode 2.0.1 is therefore not the encoder crate here. That agrees with the fork path in the panic `Location`.

## Source shape

- `E` is an enum `A(u64, u64) | B | C`. With three variants, only the first of which has fields, the tag widens to u64. That reproduces the qword `test rax,rax` and the dead `cmp eax,1` left by merging the B and C arms (both write one byte).
- Each arm writes the variant index with `<u32 as Encode>::encode` and then the fields, in derive style (`x.encode(e)?; ... Ok(())`). `R(&E)` forwards with `inline(never)`.
- The harness fork (`harness/bincode-fork`) is the addr20 packet fork plus a generic config. `Encoder` gets `type C: EncConfig`, and `u32`/`u64` encode branch on `E::C::VARIABLE` / `E::C::ENDIAN`, as bincode 2.0.1 does with `INT_ENCODING`/`ENDIAN`. `u32::encode` is not `inline(never)`. Without the generic config, the `add rdx,0x10` writer-address computation is placed earlier than in the target (scratch result, not logged).

## Inference and unknowns

- The comparison flag stops the MIR inliner from inlining `inline`-hinted callees. With default MIR inlining, each `?` error path becomes a 32-byte memcpy and the result tag is compared as a dword. The target instead compares the tag as a qword and stores it through one shared exit. Which hinted callee in the real crate is left to LLVM is unknown. Dropping the `inline` hint from `varint_encode_u32` or `Encoder::writer` alone did not reproduce the window (scratch, not logged). Like `-Cno-vectorize-slp` in earlier packets, this flag is a comparison setting, not a claim about the node build flags.
- The real names of `E`, its variants and `R` are unknown.

## Reproduce

```sh
PYTHONDONTWRITEBYTECODE=1 python3 research/work-items/RE-005-node115-serialization-enum3-size-encode/rebuild.py --check
PYTHONDONTWRITEBYTECODE=1 python3 research/work-items/RE-005-node115-serialization-enum3-size-encode/rebuild.py --rebuild
PYTHONDONTWRITEBYTECODE=1 python3 research/work-items/RE-005-node115-serialization-enum3-size-encode/rebuild.py --negatives
PYTHONDONTWRITEBYTECODE=1 python3 research/work-items/RE-005-node115-serialization-enum3-size-encode/data_destinations.py
PYTHONDONTWRITEBYTECODE=1 python3 research/work-items/RE-005-node115-serialization-enum3-size-encode/negatives/compare_upstream.py  # needs cargo cache
python3 -m unittest tests/test_serialization_enum3_size_encode_115.py
```
