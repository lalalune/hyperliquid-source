# RE-001 #3929 · MainOrHip3 field lengths and Hip3Schema dispatch

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Baseline 1edee8fdb6. Can the [registered DEX readers](../RE-007-node115-dex-registry-identity-batch-12/)
reproduce both the JSON and MessagePack tables, including the default
branches in the two eleven-entry subtables?

## Observations

| Reader VA | Code size | Data VA | Data size | LEA offset to base offset |
| --- | ---: | --- | ---: | --- |
| 0x30fef80 | 10103 | 0x69757c | 1936 | 158→0, 236→900, 1737→972, 1806→1916, 3257→1872 |
| 0x339a0a0 | 12255 | 0x75d9a8 | 1904 | 157→0, 235→900, 911→972, 972→1872 |
| 0x3f8b430 | 6946 | 0x7bf5f4 | 44 | 267→0 |

These ELF data VAs equal file offsets. At 0x30ffc23 and 0x3f8b5ea,
`48 83 c1 ee 48 83 f9 0a 0f 87` subtracts 18, compares the result
with 10 and branches above that range using an unsigned comparison.
The displacements select the fallbacks below. The eleven signed words
starting at 0x697ccc and 0x7bf5f4 reproduce these destinations relative
to the respective code starts.

| Length | [Model](../RE-007-node115-dex-registry-identity-batch-12/harness/l/src/dex.rs) candidate | MessagePack | JSON |
| --- | --- | ---: | ---: |
| 18 | asset_to_recent_oi | 3273 | 465 |
| 19–25, also outside 18–28 | fallback | 3939 | 937 |
| 26 | override_max_oi_per_second | 3855 | 749 |
| 27 | assets_at_open_interest_cap | 3811 | 614 |
| 28 | reset_recent_oi_bucket_guard | 3899 | 893 |

[Replay](hip3.py) checks the field lengths against the four live slots,
including the seven in-range fallback cells. Length is a candidate
filter. No inference about accepting a particular key follows from it.

The Hip3Schema MessagePack reader has four bases. The final eight
cells reach eight distinct local instructions. Across all 476 cells
the reader reaches 50 local destinations. The reference to 0x75dd2c
identifies an interior table at +900.

All three registered unlinked code hashes match directly. The [decoder
comparator](../RE-001-node115-decoder-switch-rodata/tables.py) checks
complete code symbols against FDE extents. Four-byte code relocations
of kinds 2, 4, 9, 41 and 42 are allowed. LEAs supply the observed input
VAs. Consumer VA plus local symbol offset plus addend minus word VA
reproduces all 971 local PC32 cells. [Records](records.json) give all
ten instruction encodings and digests. The [compiled data](linked.bin)
in VA order matches 3,884 bytes with no masks. Assigning every cell
the first base misdirects 510 words. The log reports the subset rejected by the
GNU objdump instruction check. Capstone checks the correct destinations separately.
Both four-byte shifts and one-bit changes at the first, middle and
last bytes fail for each section.

## Reproduce

Repository root, Linux x86-64, rustc 1.95.0 (59807616e, LLVM 22.1.2),
Python 3.12.3, GNU binutils 2.42, Capstone 5.0.7, offline locked inputs.
[Build](build.sh) uses the existing harness with the ThinLTO import
limit of 75 applied to the binary crate. Default settings reproduced
none of these data inputs. The two large MainOrHip3 enum visitor
candidates were 10,944 and 12,205 bytes. A global limit of 70
recovered the two MainOrHip3 inputs. The 0x339a0a0 Hip3Schema
candidate was 13,012 bytes at default and 12,316 at 70, versus
12,255 in the target. With the binary-only limit at 60 it still
measured 12,316. At 75 all three unlinked compiler hashes agree.
This is a sufficient build configuration. The original flags
remain unknown. No credit for independent layout, code, helpers,
vtables, unwind or gates.
Initial registration used `--discover --register` and `make catalogue`.

```sh
p=research/work-items/RE-001-node115-hip3-switch-rodata
for out in work/hip3-a work/hip3-b; do
    bash "$p/build.sh" "$out"
    python3 -B "$p/hip3.py" "$out" >"$out/replay.log"
    cmp "$p/offline.log" "$out/replay.log"
done
objdump -dw --start-address=0x30fef80 --stop-address=0x30ffc55 artifacts/node/115/hl-node
objdump -dw --start-address=0x3f8b430 --stop-address=0x3f8b610 artifacts/node/115/hl-node
(cd "$p" && sha256sum -c MANIFEST.sha256)
make verify catalogue-check
```

[Raw comparison output](offline.log) comes from static analysis only.
