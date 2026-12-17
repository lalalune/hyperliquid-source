# RE-002 #3929 · Node #115 Serde and sysroot relocations

Linux x86-64 `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `5f654c077e40aeffc077e73d88bd349e59e6fe55`. The question is whether
disjoint FDEs predict remaining PC-relative references in the Wave 20
Serde and sysroot compiler matches. The packet preserves their original
dependency attributions. No new extent, first-party bytes or acceptance gates.

## Evidence

`selection.json` pins the seven licensed compiler censuses, their Rust 1.95.0
body archives and the base registry hash. The selector takes unequal, unplaced
dependency windows with relocation records in the priority merge. Duplicate
starts use the original packet order. The 2,717 inputs form 479 templates by
exact unlinked bytes and ordered (offset, kind, addend). Each extent is
checked against the target's .eh_frame and .text. Addresses are ELF VAs.

The pinned #3929 vendor algorithm reserves 722 witnesses by address.
It decodes destinations only there, proposes translations between regions
when witnesses agree and carries local PLT32 distances under 4096 bytes
only across equal unwind lengths. All 1,995 plans are frozen before testing
their target bodies. For example, witness 0x21f7120 predicts the entire
0x2213ca0..0x2213fdf extent (FDE 0x10e13b0). The rebuilder writes signed
little-endian S + A - P into four compiler zeroes. Failed fields retain
those zeroes and their original relocation masks. No other normalization.

| Dependency | Upgraded | Newly exact FDEs | Exact extent bytes | Raw byte gain |
| --- | ---: | ---: | ---: | ---: |
| vendored-crates | 1,878 | 26 | 17,641 | 35,950 |
| rust-alloc | 92 | 1 | 2,075 | 1,183 |
| rust-core | 25 | 0 | 0 | 1,044 |

Raw equality rose from 717,499 to 755,676 of 772,615 bytes. Of 15,173
proposals, 2,104 PC32, 4,135 PLT32 and 4,043 GOTPCREL fields matched.
Each accepted field failed when shifted by eight. Flipping one placed bit
per window also failed under the surviving masks. See `offline.log`.
`comparison.json` records peers, trials, offsets and remaining differences.
`previous.json` preserves registry inputs, `placed.bin` the new source bodies
and `rejected.bin` the 1,968 incomplete trials. The Wave 20 consolidation
requires exact registry replay, so its existing place_references call pattern
and archive test now include this batch.

## Replay

From the repository root with Python 3.12.3 on Linux x86-64, offline.

```sh
export PYTHONDONTWRITEBYTECODE=1
p=research/work-items/RE-002-node115-deps-wave-serde
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 "$p/rebuild.py"
python3 -m unittest discover -s tests -p test_deps_wave_serde_115.py -v
python3 -m unittest discover -s tests -p test_wave20_consolidation_115.py
make catalogue-check
```

To regenerate the selection and comparison from the base, use
`git show 5f654c077:research/byte-windows.json >work/registry-before.json`
then `python3 "$p/rebuild.py" --base work/registry-before.json`.
This reuses pinned upstream compiler outputs. A fresh locked offline test
of the serde-json-b harness stopped at missing tikv-jemallocator.
No target execution. The remaining 4,891 fields still hide 16,939 differing
bytes. Exact displacements alone establish neither helper identity nor
data, vtable or full ELF closure. Next, resolve variable callees using
independent call sites and type evidence.

## Concurrent Wave 20 evidence

At 11ce31103 the independent i3929-wave20-serde-peer-relocations
replay selected only 911 of its 2,099 plans after applying this packet.
It selected witnesses from active unplaced rows. The minimal replay
change authenticates previous.json, each prior pointer and unchanged
target metadata before rebuilding the original partition. Its compiler
archives, recorded outputs and rejection controls remain unchanged.
The two trial counts overlap and must never be added together.
