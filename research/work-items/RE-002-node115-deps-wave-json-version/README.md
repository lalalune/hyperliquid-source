# RE-002 #3929 · Node #115 serde_json source coordinates and escaped strings

Target Linux x86-64 `artifacts/node/115/hl-node` SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 711c6fc37 with the deps-wave-islands and deps-wave-serde packets.
Can the read.rs:570:9 reference from the uncovered ranges distinguish
public revisions? Can these builds supply new complete dependency matches?

## Evidence

The Rust driver exercises slice and reader parsing, RawValue, Value and
pretty printing. The three independent analysis manifests select exact
upstream serde_json releases (MIT OR Apache-2.0) with raw_value. The
first two use checksum-locked Cargo registry sources. The third uses
the existing node-runtime vendor copy at upstream commit
20572a6d066958542d79cdd6cf1a7cd9f0c8e1f8. The 151 and 154 lockfiles
differ only at serde_json. The 142 release also uses ryu instead of zmij.
These are experimental builds. The original workspace remains unknown.

The #115 RELATIVE relocations identify 372 serde_json Location slots
in .data.rel.ro. Deduplicating on the full src-relative path, line and
column yields 59 coordinates. records.json preserves each slot VA,
probe ELF digests, both set differences and exact intersections.
Only build-directory prefixes are removed.

| Candidate | Shared | Probe only | Target only | Shared read.rs | Shared de.rs |
| --- | ---: | ---: | ---: | ---: | ---: |
| 1.0.142 | 39 | 9 | 20 | 16 | 7 |
| 1.0.151 | 43 | 5 | 16 | 16 | 11 |
| 1.0.154 | 27 | 23 | 32 | 0 | 11 |

All 16 shared reader sites from 1.0.151 occur 27 lines later in 1.0.154.
For example #115 slot 0x64229e8 records read.rs:570:9, reproduced as
597:9 in 1.0.154. No offset adjustment gets credit. Among these three
builds 1.0.151 fits best. Adjacent revisions, private edits and build
features remain open. Absence from a probe alone cannot exclude a revision.

## Two new complete comparisons

The ThinLTO 1.0.151 build with linker option --emit-relocs preserves
.rela.text and .symtab. Of its two 624-byte format_escaped_str symbols
the lower VA supplies the comparison. compiler.json contains the
unmodified compiled symbol, original references, local allocator helper
and two tables. comparison.json records all before and after differences.
Both extents use target ELF VAs and exact .eh_frame bounds.

| Start | End exclusive | Initially equal | After placement |
| --- | --- | ---: | ---: |
| 0x2f1e4f0 | 0x2f1e760 | 584 | 624 |
| 0x5bdad70 | 0x5bdafe0 | 579 | 624 |

The destination plan reads data and separate helper extents before either
caller comparison. The compiler ESCAPE and HEX_DIGITS arrays occur together
once at 0x946dcc. Their RELATIVE slots are 0x64e13d8 and 0x64e13e0.
The memcpy GLOB_DAT slot is 0x64df508. Each caller has a single separate
111-byte FDE within 4096 bytes matching the compiler reserve helper
apart from its own three ELF references, at 0x2f1ebb0 and 0x5bdac70.
The helper internals remain open. The caller uses seven GOTPCREL and
six PLT32 fields. Write S + A - P at each source relocation, with A = -4.
The resulting 1,248 bytes in placed.bin match without masks.
Both windows are vendored-crates. No first-party or gate changes.

Changing the low byte of each placed field by eight fails all 26 times.
Helper, table and caller corruption fail separately. The version tests
reject incorrect paths and columns and prevent duplicate site credit.
The caller code alone cannot discriminate a crate version.

## Replay

From repository root, Linux x86-64, Python 3.12.3, rustc 1.95.0
(59807616e), release opt-level 3, overflow checks enabled, ThinLTO.

```sh
export PYTHONDONTWRITEBYTECODE=1
p=research/work-items/RE-002-node115-deps-wave-json-version
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 "$p/compare.py"
python3 "$p/escape.py"
python3 -m unittest discover -s tests -p test_deps_wave_json_version_115.py -v
CARGO_HOME=/usr/local/cargo bash "$p/build.sh"
make catalogue-check
```

build.sh requires cached locked registry inputs. It runs only the local
probe tests. The default Python replay needs no crate cache. With fresh
builds, --built compares coordinate sets and the two placed source bodies.
Full probe addresses and ELF hashes can vary with source paths.
To regenerate after the builds use compare.py --write and escape.py --write.
See offline.log. Next compare other releases around 1.0.151 and recover
the reserve helper's finish_grow and handle_error bindings independently.
