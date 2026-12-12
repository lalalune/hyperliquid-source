# RE-002 · sysinfo collections, system information and Linux hardware monitoring

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

The [compiled sections](linked-code.bin) reproduce 34,613 bytes
across 56 entire FDEs. Before linkage 32,787 bytes matched. Thirty
upgrades retain their earlier IDs, boundaries and source-section
hashes, including the 5,821-byte get_components and 3,128-byte
new_with_specifics methods. Twenty-six new foundation / rust-core
windows add 4,980 bytes. Six previously covered FDEs were recompiled
and are excluded from the new matches.

## Placement and controls

The [verifier](rebuild.py) uses four adjacent codegen units from
the [sysinfo 0.29.11 build](../RE-002-node115-sysinfo-start-link/README.md)
and four complete methods in two later units. The sysinfo
[MIT notice](../RE-002-node115-sysinfo-start-link/sysinfo-LICENSE)
and archive hash are checked on replay.

* Two adjacent Vec drop methods at 0x5cba3e0 and 0x5cba460 have equal
  object bodies. Both possible type assignments are preserved in the
  alias group. Source order predicts two distinct sets of references.
  Swapping either role fails a complete caller. The exact generic
  types remain inferred.
* Twenty-one [switch entries](linked-jump.bin) fit precisely between
  the aligned end of the memory paths and a live hwmon string block.
  Fourteen merged words and format strings use the prior pool bounds
  or complete NUL-separated records. The network.rs source locations
  select one of the duplicate empty hash table groups. The
  thread/local.rs record at 0x64c4a10 precedes three consecutive Rayon
  coordinates. An earlier Tokio placement at 0x64c58d0 would fail
  the system constructor and remains in the rejected assignment list.
* Two compiler sections use the independently established RandomState
  KEYS location. The replay repeats all 203 disjoint panic-counter
  trials, then uses Rust LLD for four separate GOTTPOFF opcodes in the
  original TLS geometry. A displacement eight bytes away fails.
* The [comparison](linked-comparison.json) records 608 shifted fields
  for new matches, 22 more for previous matches, 1,514 alternate
  placements and 21 shifted switch entries. Every negative control
  fails. Relocation positions are omitted only in candidate discovery.
  No target operand supplies a compiler field. Neither the node nor
  the probe was run.

The [aligned text](linked-text.bin) extends the preceding process
image by 58 FDEs. All runs match byte for byte, with no masks.
Previously covered bytes and alignment do not earn additional credit.

| Half-open span | FDEs | Padding | Bytes |
| --- | ---: | ---: | ---: |
| 0x5caca20..0x5cc15a0 | 136 | 1,077 | 84,864 |
| 0x5ccc840..0x5ccc860 | 1 | 9 | 32 |
| 0x5ccd5f0..0x5ccd6d0 | 3 | 18 | 224 |

This evidence does not establish every crate version uniquely or
close the remaining code, data and whole-ELF gaps.

## Offline reproduction

Run the locked build steps in the
[CPU packet](../RE-002-node115-sysinfo-start-link/README.md#offline-reproduction),
preserving the target directory, archive cache and three registry snapshots.
The [offline log](offline.log) captures two independent target directories
on Rust 1.95.0, with the local probe path replaced by `(probe)`.
The replay also needs the x86_64-unknown-linux-gnu Rust sysroot and
LLD, GNU as and Python 3.14 with pyelftools 0.33.

```sh
p=research/work-items/RE-002-node115-sysinfo-system-link
python3 -B "$p/rebuild.py" --target-dir "$CARGO_TARGET_DIR" --registry "$d/base.json" --latest "$d/latest.json" --snapshot "$d/snapshot.json" --crate "$cache/tokio-1.53.1.crate"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```
