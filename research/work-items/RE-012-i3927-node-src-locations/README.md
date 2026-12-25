# RE-012 #3927: the 342 `node/src` panic Locations outside consensus, and the names of their files

- Issue: #3927 (node-runtime), data part of the identity gate
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`, read as data and never run
- Claim status: observation, re-derived from the target by `locations.py --verify`
- Scope included: every `core::panic::Location` in `.data.rel.ro` that names a file of `node/src`, and the names
- Scope excluded: `node/src/consensus` ([RE-008-node115-consensus-locations](../RE-008-node115-consensus-locations/README.md)),
  and the Locations of other crates that node-runtime code reaches

## Result

`.data.rel.ro` has 342 such records in 21 files, the number that the
[closure](../RE-012-node115-node-runtime-closure/README.md) found. A Rust 1.95.0 probe emits one record for each of the
244 distinct triples of file, line and column. All 342 records of #115 are equal to the record with the same triple.

| Kind | Windows | Bytes | Equal |
| --- | ---: | ---: | ---: |
| Location records, `.data.rel.ro` | 342 | 8,208 | 342 |
| File names with their final zero byte, `.rodata` | 21 | 495 | 21 |

The 363 windows are in `research/data-windows/fp-node-runtime-node-src-locations.json`. No data window covered any of these
addresses before (main 5ca1327c60).

- A record is one `R_X86_64_RELATIVE` word, zero in the file, whose addend is the address of the name; then the length of the
  name (u64), the line and the column (u32 each). No other dynamic relocation is in a record.
- All records of one file point to one name, and a zero byte follows it. The probe has the name as a string of
  `.rodata.str1.1`, a section whose strings the linker may merge.
- 98 records repeat a triple, because the code that panics there is in more than one codegen unit or instance. Each is a window.

## What this does not show

- The files, lines and columns were read from #115 (`target.json`), and so were the addends. So the comparison confirms the
  layout, the spelling of the paths and the extent of each object. It says nothing about the source at those lines.
- Whether the rebuilt function of a caller has its panic at the same line is not compared. The harnesses have other files.
- No function window, owner or gate changes.

## Reproduce

```sh
P=research/work-items/RE-012-i3927-node-src-locations
(cd $P && sha256sum -c MANIFEST.sha256)
python3 $P/locations.py --verify
python3 -m unittest tests.test_node_runtime_node_src_locations_115
```

To build again: `--build DIR` (a new directory, Rust 1.95.0, no dependencies), then `--objects DIR`. `--scan` writes
`target.json` and `--register` the windows. `locations.py` is that of the consensus packet with another path prefix, a
shorter call (two records of `utils.rs` are nine columns apart), and the names. [offline.log](offline.log) has the output.

Registered elsewhere: `0x436a23` by `node115-dobj4-436a23`, `0x64ab258` by `node115-dobj4-64ab258`, `0x64ab270` by `node115-dobj4-64ab270`, `0x64ab288` by `node115-dobj4-64ab288`, `0x64ab2e0` by `node115-dobj4-64ab2e0`, `0x64ab2f8` by `node115-dobj4-64ab2f8`, `0x64ab328` by `node115-dobj4-64ab328`, `0x64ab340` by `node115-dobj4-64ab340`, `0x64ab358` by `node115-dobj4-64ab358`, `0x64ab370` by `node115-dobj4-64ab370`, `0x64ab388` by `node115-dobj4-64ab388`, `0x64ab3a0` by `node115-dobj4-64ab3a0`, `0x64ab3b8` by `node115-dobj4-64ab3b8`, `0x64ab3d0` by `node115-dobj4-64ab3d0`, `0x64ab3e8` by `node115-dobj4-64ab3e8`, `0x64ab400` by `node115-dobj4-64ab400`, `0x64ab418` by `node115-dobj4-64ab418`, `0x64ab430` by `node115-dobj4-64ab430`, `0x64ab448` by `node115-dobj4-64ab448`, `0x64ab460` by `node115-dobj4-64ab460`, `0x64ab478` by `node115-dobj4-64ab478`, `0x64ab490` by `node115-dobj4-64ab490`, `0x64ab4a8` by `node115-dobj4-64ab4a8`, `0x64ab4c0` by `node115-dobj4-64ab4c0`, `0x64ab4d8` by `node115-dobj4-64ab4d8`, `0x64ab4f0` by `node115-dobj4-64ab4f0`, `0x64ab508` by `node115-dobj4-64ab508`, `0x64ab520` by `node115-dobj4-64ab520`. Another packet put the same function on main first, so this packet keeps its evidence without a window.
