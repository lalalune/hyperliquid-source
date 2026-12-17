# RE-015 · Node #115 `global_constants` CGU reference census (partial identity)

- **Component / Issue**: `constants`, Refs #3909 (identity gate: relocations, consuming references, initializers)
- **Target**: Linux x86-64 `hl-node` #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- **Harness**: the build of [RE-015-node115-constants-cgu-data-identity/harness](../RE-015-node115-constants-cgu-data-identity/harness) (`rustc 1.95.0`, same flags and remap). This packet adds no new Rust source.
- **Method**: static ELF comparison only. The captured node binary is never executed.

## Result

[verify.py](verify.py) classifies **every** relocation-bearing field in the 40 relocation-qualified CGU FDEs (`0x1772f80..0x1778ad7`) plus `Chain::fmt` `0x1778c60` by its node #115 destination. It then checks each destination against the harness. Total: **475 fields, 203 distinct destinations, 203/203 consistent**.

| Destination class | fields | distinct | check | outcome |
|---|---:|---:|---|---|
| `cgu_code` (CGU window starts) | 85 | 26 | one-to-one window map | 26/26 |
| `extra_code` (other `.text`) | 6 | 3 | window, or equal-size body relocation-qualified | 3/3 (`0x5c56920` window; `0x1778b60`, `0x1778bd0` bodies, both already registered) |
| `plt` | 19 | 1 | JUMP_SLOT symbol | `_Unwind_Resume` both |
| `rodata_cgu`, `relro_cgu`, `aws_table` | 116 | 103 | accounted by the data-identity packet | already accounted, not re-credited |
| `rodata_pool` (merged constants outside the CGU block) | 37 | 31 | bytes over a code-derived extent | 31/31, **384 B equal** |
| `relro_other` | 1 | 1 | `Location` path/line/col | `serde_json/src/read.rs:580:59` equal |
| `got` | 211 | 38 | relocation type, target map, target body | 38/38 consistent (see below) |

**rodata_pool extents** come from the node instruction stream only: the load operand size (`subpd`, `punpckldq`, `xorpd`: 16 B; `movsd`: 8 B), an immediate length in the next three instructions (`mov edx, N` or `mov qword [mem], N`; 8-byte `AwsName` strings such as `FBinPerp`, plus 4-byte `unit`, `EaMm`, `EaTx`), or a parsed `fmt` template (11 templates).

**GOT slots (38).** 1 `GLOB_DAT memcpy` in both images. 37 `R_X86_64_RELATIVE`, all mapped one-to-one:
- 6 point at CGU windows (the CGU export slots `0x64e23e0..0x64e2418`).
- 2 point at data: serde_json `POW10` `0x945558` (2,472 B) and `core::unicode WHITESPACE_MAP` `0x479266` (256 B). Both are byte-equal over the harness symbol size.
- 29 point at functions. 24 have equal-size bodies that are relocation-qualified; 23 of those were **already registered** by other lanes. **Newly registered**: `std::env::home_dir` `0x5c9abb0` (490 B, 447 raw-equal, 430/430 non-relocation bytes equal, 15 relocation fields), as `node115-std-5c9abb0` (`dependency: rust-std`, so it adds no constants first-party credit).
- 5 differ in extent (open gaps, owned by other lanes): jemalloc `_rjem_malloc` `0x6355830` (194 vs 178), `_rjem_sdallocx` `0x635de30` (165 vs 152), `StrRead::parse_str` `0x5c56b60` (619 vs 1069), `std::fs::read_to_string::inner` `0x5ca4940` (1033 vs 1662), `parse_long_integer` `0x5c51b90` (471 vs 979). All 5 already have registered node windows.

**STATIC_CONFIG** (correction): the `LazyLock<StaticConfig>` at `0x64f06c0` is **file-backed, in `.data`**, not NOBITS as the data-identity README says. GOT `0x64e0918` holds `RELATIVE 0x64f06c0`. Its 88 bytes are: one `RELATIVE` init-fn pointer at +0 to `StaticConfig::new` `0x17785f0` (a CGU window; the harness has `0x4ad60`), plus 80 raw-equal bytes, including the `Once` state word `3` at +0x50. Harness `STATIC_CONFIG` is 88 B in `.data`, with the same layout.

## Observations, inferences, unknowns

- *Observed*: every count above is re-derived from the node binary plus the committed [ours-ref.bin](ours-ref.bin) by `verify.py` (offline), and reproduced from source by `verify.py --rebuild` ([offline.log](offline.log)).
- *Inferred*: the `fmt` template grammar (`0x00` ends; a byte below `0x80` is a literal length; `0xc0` is an argument followed by a trailing literal length, `0` ending). It fits all 11 templates, but it is not taken from rustc source. A shorter parse would under-claim; a longer one would fail the byte check.
- *Inferred*: the `POW10`/`WHITESPACE_MAP` extents use harness symbol sizes.
- *Unknown / not covered*: the CGU function **order** in `.text` (the harness order differs; see notes in the data-identity packet). Bodies of the 5 unequal-extent targets. Runtime values that `STATIC_CONFIG` holds after `Once` completes (dynamic, filled by `StaticConfig::new`). The `f64` table `0x4671d0` and the second `AwsName` table `0x63f8788`. The identity gate stays **open**.
- Repository checks at packet time: `make verify` and `make catalogue-check` were already red on origin/main because of other lanes' files (net-utils packet digest; RE-006 orderbook evidence digest and window source; duplicate fee/upper-twin windows). This packet's window was checked directly with `tools/byte_progress.compare` (offline.log, unit test).

## Reproduce

```sh
python3 research/work-items/RE-015-node115-constants-cgu-reference-census/verify.py
python3 research/work-items/RE-015-node115-constants-cgu-reference-census/verify.py --rebuild
python3 -m unittest tests.test_constants_cgu_reference_census_115 -v
(cd research/work-items/RE-015-node115-constants-cgu-reference-census && sha256sum -c MANIFEST.sha256)
```
