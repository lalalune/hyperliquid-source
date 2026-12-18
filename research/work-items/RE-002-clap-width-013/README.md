# RE-002 #3929 · Which width release reproduces the nine help callers?

Dependencies (foundation allocation), Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Baseline 62418c8485. Static analysis only. No gate change.

## Reproduce

From the repository root, use Bash with rustc and Cargo 1.95.0, Python 3.12
and pyelftools 0.33. Use fresh target directories. The existing Wave 5 probe
supplies the clap exercise. prepare.py takes the clap-alloc-roles-link lock
and substitutes only the checksum-pinned unicode-width record from vendor
census build1. Both locks use clap 2.34.0 without default features, textwrap
0.11.0 and tikv-jemallocator 0.6.0. Release uses opt-level 3, ThinLTO and
overflow checks. The only extra rustc flag saves intermediate objects.

```bash
p=research/work-items/RE-002-clap-width-013
python3 "$p/prepare.py"
export CARGO_BUILD_JOBS=5 RUSTFLAGS="-C save-temps"
for v in 13 14; do
  cargo +1.95.0 fetch --locked --manifest-path work/c$v/Cargo.toml
done
for pair in 13a 13b 14a; do
  cargo +1.95.0 build --offline --locked --release --manifest-path work/c${pair:0:2}/Cargo.toml --target-dir work/new$pair
done
sha256sum artifacts/node/115/hl-node work/c{13,14}/{Cargo.toml,Cargo.lock,src/main.rs}
python3 "$p/compare.py" work/new13a work/new13b work/new14a
sha256sum "$p"/{records.json,bodies.bin}
python3 "$p/register.py"
python3 -m unittest -v tests.test_audit_i3929_harness_same_extent_wave2_115 tests.test_re002_help_display_width115
```

The builds used cached locked inputs. Fetch is only for cache population.
See [offline.log](offline.log) for input and output hashes and per-body
counts. To regenerate, append `--write` to the comparison and use
`register.py --apply` before regenerating the catalogue.

## Evidence

The [display-width survey](../RE-002-node115-help-display-width/results.json)
provides the 19 call sites. The rebuilt objects independently identify all
19 by symbol, instruction bytes and destination. Each uses xor edx,edx then
an indirect call via 0x64e1d40, a RELATIVE slot pointing to 0x5d01bc0.
[records.json](records.json) gives full half-open ELF VA ranges, FDEs,
per-field source symbols, addends, target displacements decoded relative
to field end, and available dynamic addends. All nine .text FDE lengths
equal their distinct executable STT_FUNC sections.

| Start VA | Method | Bytes | 0.1.14 control |
| --- | --- | ---: | --- |
| 0x1641950 | Help::write_args | 2464 | 90 fixed bytes differ |
| 0x16422f0 | Help::write_args | 2464 | 96 fixed bytes differ |
| 0x1642c90 | Help::write_args | 2466 | 79 fixed bytes differ |
| 0x1643640 | Help::write_args | 2660 | no equal length |
| 0x16440b0 | Help::write_all_args | 4273 | 4270 B |
| 0x1645a00 | Help::write_subcommands | 2256 | 2240 B |
| 0x1648200 | Help::write_before_after_help | 397 | 394 B |
| 0x1648390 | Help::write_arg | 10487 | 10465 B |
| 0x165bcd0 | Wrapper::fill | 4057 | 4302 B |

## Comparison and limitations

Both 0.1.13 builds agree on code, relocation rows, CFI and exception data.
Unlinked objects yield 29,228/31,524 raw-equal bytes and zero raw-equal
functions. Masking only four bytes per object PC32 (276), PLT32 (104) and
GOTPCREL (237) leaves 29,056/29,056 equal bytes. No field was filled from
the node. The two 2464-byte instances differ at six fixed positions when
crossed. A one-byte shift and a first-byte flip each fail every comparison.
The first three rows preserve Wave 2 mismatches as prior candidates. The
remaining six reproduce 24,130 bytes already registered by
[p01](../RE-002-i3929-p01-clap-parser-help/) in 85e3616e1a. Their complete
compiler body hashes agree. Only the three Wave 2 rows (7,394 bytes)
are replaced. No new windows are counted.

All 16 direct edges between these sections land at the matching method.
The FDE instruction streams agree after ignoring trailing zero padding,
as do 1,348 bytes at the corresponding LSDA pointers over object table
lengths. CIE/personality identity, independent target LSDA end bounds,
and the remaining 582 relocation sites (helpers, imports, constants and
possible vtables) remain open. Field-end displacements alone do not prove
symbol identity. The result supports this version and feature combination
over the 0.1.14 alternative. It cannot uniquely determine the node lock,
fork history, flags or whole ELF. Next check the write_arg data references
against the clap source locations and formatter dispatch records.
