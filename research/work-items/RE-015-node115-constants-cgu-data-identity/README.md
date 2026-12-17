# RE-015 · Node #115 `global_constants` CGU data-block identity

- **Component / Issue**: `constants` (`global_constants/*`), Refs #3909 (identity gate, data part)
- **Target**: Linux x86-64 `hl-node` #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- **Toolchain**: `rustc 1.95.0 (59807616e 2026-04-14)`, `opt-level=3`, `lto="thin"`, `overflow-checks`, `serde 1.0.230`, `serde_json 1.0.152 (raw_value, unbounded_depth)`, `memchr 2.8.2`, `tikv-jemallocator 0.6.0`, `RUSTFLAGS=--remap-path-prefix=<crates.io serde_json-1.0.152>=/home/ubuntu/hl/code_Mainnet/z_vendor/serde_json`
- **Method**: static ELF comparison only; the captured node binary is never executed.

## Result

One build of [harness/](harness/) matches, byte for byte, the three data blocks owned by the `global_constants` CGU, and keeps all 40 CGU FDEs (23,050 B) relocation-qualified:

| Block | Node #115 range | Bytes | raw | jump-table cells | reloc pair | reloc equivalent body | reloc string equal | mismatched |
|---|---|---:|---:|---:|---:|---:|---:|---:|
| `.rodata` CGU block (7+1 jump tables, literals) | `0x481928..0x482150` | 2,088 | 764 | 1,324 | 0 | 0 | 0 | 0 |
| `.data.rel.ro` CGU block (Locations, vtables) | `0x64111d8..0x6411450` | 632 | 424 | 0 | 32 | 32 | 144 | 0 |
| `.data.rel.ro` `AwsName` `(&str)` table, 79 entries | `0x6410ce8..0x64111d8` | 1,264 | 632 | 0 | 632 | 0 | 0 | 0 |
| **Total** | | **3,984** | 1,820 | 1,324 | 664 | 32 | 144 | **0** |

Classes (see [verify.py](verify.py)): **raw**, the same byte at the same block offset. **jump-table cell**, a 4-byte relative cell whose destination maps through a relocation-qualified code pair. **reloc pair**, an `R_X86_64_RELATIVE` slot whose target maps through a code or data pair. **reloc equivalent body**, a slot whose target is a CGU FDE of the same size that compares equal outside relocation fields. This covers the identical-body twins `0x1774c80`/`0x1774bf0` (Once closure shim/body) and `0x1774c60`/`0x17785b0` (`expecting` thunks). **reloc string equal**, a slot to a `&str` whose raw-equal length and full contents are identical. The harness-side block is located only through anchor pairs produced by the code windows, never by searching for content.

Code check on the same build: 40/40 CGU FDEs relocation-qualified, plus 4 extra windows: `SliceRead::position_of_index` `0x5c56920`, `Chain::fmt` `0x1778c60`, the `<io::Error as Debug>::fmt` thunk `0x5ca5610` and `Repr as Debug::fmt` `0x5ca7ea0` (1,237 B). The destination map is one-to-one. All 22 `Location` records reached from those windows now have **identical** paths, lines and columns (path-differs 16 -> 0).

## Observations (binary-backed)

1. **`aws_name.rs:213:29` guard.** `Location` `0x6411208` and `"not implemented"` `0x481f69` sit inside the CGU blocks. They are referenced only from `0x2e13a1d`/`0x2e13a24` and `0x2e13a38`/`0x2e13a3f` in the consumer `0x2e11b00`, after `STATIC_CONFIG` is forced (GOT `0x64e0918`, `Once` state `+0x50`) and `cmp byte [r14+0xbd5],0` (Chain::Local).
2. **Once vtable ownership.** The `LazyLock<StaticConfig>` `Once::call_once_force` closure vtable `0x6411220` is referenced by about 160 LEA sites across many crates. Every `STATIC_CONFIG` force is inlined through one `global_constants`-owned instantiation. Its `once.rs:219:20`/`219:49` Locations follow it at `0x6411248`/`0x6411260`.
3. **Chain is a `global_constants` type with `derive(Deserialize)`.** The CGU `.rodata` holds, in this order: the `Chain::fmt` jump table `0x4820f4`, `"enum Chain"` `0x482104` (LEA `0x46ddb5b`, `0x57d1bbb`), `"variant identifier"` `0x48210e` (LEA `0x14c2a0b`, `0x26a1abb`, `0x46ddf1b`, `0x57d193b`), `"struct StaticConfig"` and `"LocalSandboxTestnetMainnet"` (also used by the pointer tables `0x6479890` and `0x648e198` in other CGUs).
4. **dyn Debug vtable `0x6411298`** = `(drop_in_place::<io::Error> 0x1774cf0, 8, 8, <io::Error as Debug>::fmt 0x5ca5610)`.
5. **Vendored serde_json.** The 11 serde_json `Location`s in the relro block point at `/home/ubuntu/hl/code_Mainnet/z_vendor/serde_json/src/de.rs` (58 B) and `.../src/read.rs` (60 B). With `--remap-path-prefix` the crates.io 1.0.152 sources produce identical path strings and identical line/column values.

## Inferences (not proven)

- The guard is a source-level match arm `Chain::Local => unimplemented!()` after a `STATIC_CONFIG` access. The harness models it as `AwsName::for_chain` at `aws_name.rs:207..217` (arm on line 213, column 29). The real name, receiver and non-Local return value are **unknown**, because the consumer discards the result. Only the constants it emits and their placement are matched here.
- The original build vendored `serde_json` as a non-member path dependency under `/home/ubuntu/hl/code_Mainnet/z_vendor/`. The remap reconstructs that build environment; no byte is rewritten after compilation.
- `harness/app` is a driver only: it exercises `Chain` deserialisation (through `BoolDeserializer`, so the `expecting` string is retained), `Display` and the guard.

## Not covered (identity gate stays open)

- CIE/FDE/LSDA unwind bytes of the 40 CGU FDEs.
- `.rodata.cst4`/`.cst8` merge-pool entries (`0x459e48`, `0x458fb8`), CGU export GOT slots (`0x64e23e0..0x64e2418`), and the `STATIC_CONFIG` object (`0x64f06c0`). Correction: that object is file-backed in `.data`, not NOBITS (88 B, a `RELATIVE` init-fn pointer plus a `Once` state word). Its bytes are checked in [RE-015-node115-constants-cgu-reference-census](../RE-015-node115-constants-cgu-reference-census/README.md). Its post-`Once` contents are runtime state.
- The `f64` table `0x4671d0` and the second `AwsName` table `0x63f8788` (owner not yet established).
- The block boundaries are inherited from `RE-015-i3909-cgu-reloc-placements` and `RE-015-node115-constants-serde-json-residual-pair`.

## Controls ([controls.log](controls.log))

| Build | data accounted | mismatches | Location paths differing |
|---|---:|---:|---:|
| A: residual-pair harness (no guard, no Chain, registry path) | 3,746 / 3,984 | 119 | 16 |
| B: this harness without `--remap-path-prefix` | 3,885 / 3,984 | 22 | 16 |
| this harness (`verify.py --rebuild`) | **3,984 / 3,984** | **0** | **0** |

The unit tests also reject a flipped data byte, a jump-table destination shifted by 8, and a wrong string digest.

## Reproduce

```sh
python3 research/work-items/RE-015-node115-constants-cgu-data-identity/verify.py
python3 research/work-items/RE-015-node115-constants-cgu-data-identity/verify.py --rebuild
python3 -m unittest tests.test_constants_cgu_data_identity_115 -v
(cd research/work-items/RE-015-node115-constants-cgu-data-identity && sha256sum -c MANIFEST.sha256)
```
