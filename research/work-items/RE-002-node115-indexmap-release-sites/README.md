# RE-002 · IndexMap source location evidence across 33 releases

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

The [version comparison](../RE-002-node115-indexmap-version-link/)
tests nine candidate releases. This check expands the comparison to
all 33 IndexMap 2.x releases in the [pinned list](versions.json), from
2.0.0 through 2.15.0. It includes packages with other hashbrown
requirements. No release is selected by the starting harness lock.

Only **2.10.0** reproduces all four initial locations. Its recorded upstream
revision is [91dbcc55](https://github.com/indexmap-rs/indexmap/tree/91dbcc55d2b6be52b7f99929aebb7204a6576189).
The five 2.11.x releases and 2.12.0 reproduce one of those locations each.
The other 26 have no match among those four. Some source expressions differ
or are absent in those releases. The [report](comparison.json)
distinguishes no source candidate from no matching descriptor.

| Vendor file | Source expression | Line | Column | Distinct target descriptors |
| --- | --- | ---: | ---: | ---: |
| src/map.rs | Shared index | 762 | 26 | 5 |
| src/map.rs | Mutable index | 820 | 30 | 3 |
| src/map/core.rs | Replace entry | 344 | 56 | 7 |
| src/map/core.rs | Reserve capacity | 527 | 19 | 7 |

After selecting this candidate, I checked the other ten source
positions in the same two files and src/map/core/entry.rs. These are
follow-up checks on the same image. Across the 14 positions, 2.10.0
accounts for all 52 descriptors. The next best releases (2.7.0, 2.7.1,
2.8.0 and 2.9.0) account for nine positions each.

| Vendor file | Source expression | Line | Column | Distinct target descriptors |
| --- | --- | ---: | ---: | ---: |
| src/map/core.rs | Entry hash | 51 | 15 | 4 |
| src/map/core.rs | Key equivalence | 59 | 35 | 8 |
| src/map/core.rs | Missing index | 75 | 10 | 4 |
| src/map/core.rs | Capacity assertion | 84 | 5 | 1 |
| src/map/core.rs | Unreachable branch | 86 | 68 | 1 |
| src/map/core.rs | Additional capacity | 249 | 25 | 2 |
| src/map/core/entry.rs | Key access | 176 | 22 | 3 |
| src/map/core/entry.rs | Value access | 186 | 22 | 1 |
| src/map/core/entry.rs | Mutable access | 195 | 26 | 2 |
| src/map/core/entry.rs | Mutable access | 202 | 26 | 4 |

The [check](compare.py) derives both line and column from each source
archive. For each vendor suffix it requires a unique path in .rodata.
An R_X86_64_RELATIVE record must bind the start of that path to the
first field of a 24-byte descriptor in .data.rel.ro. Check the zero
field before relocation, exact byte length, line and column. All 52
addresses are distinct. Increasing any column by one loses all matches
for that expression. No measured wrapper operands supply the locations.

This supports a source revision hypothesis. A fork, patched source or
different release preserving these locations could pass. The comparison
assigns no raw byte credit, changes no original candidate labels and
does not establish the whole Cargo graph. The linked comparison is
separate from this source test.

## Offline replay

The [Cargo sparse index](https://index.crates.io/in/de/indexmap) supplies
the SHA-256 checksums. Place the 33 archives from
`https://static.crates.io/crates/indexmap/indexmap-VERSION.crate`
under an ignored work directory. The script reads the tar members in
memory, verifies the archived sources and uses the static ELF. It needs
Python 3.14 and the repository's ELF reader.

```sh
p=research/work-items/RE-002-node115-indexmap-release-sites
python3 -B "$p/compare.py" work/indexmap-releases
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

See [offline.log](offline.log) for the recorded comparison.

## Registered comparison

The combined Wave 20 verification stopped at `registered Wave-20
windows differ from the merge plan`. Its placement list lacked
eight [IndexMap methods](../RE-002-node115-indexmap-version-link/),
15 [typed lookups](../RE-002-node115-indexmap-key-link/) and the
324-byte Rc cleanup at 0x1675490 in the
[clap error study](../RE-002-node115-clap-error-methods-link/).
Replay now checks the three linked archive digests and those 24
placements against the original unlinked hashes. The 2.7.1 labels
describe the initial census, and the placement metadata identifies
the 2.10.0 compiler probe. The two partial lookups and all other
unconfirmed roles remain outside the complete matches.
