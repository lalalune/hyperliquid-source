# RE-002 p13 · h2 0.3.26 DynStreams::send_reset, three copies (0x170c820, 0x24939b0, 0x2493f70)

Linux x86-64 hl-node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. MIT. No gate change. Dependency code
(`dependency: vendored-crates`, `vendored-crates:h2`), not first-party credit. Issue 11389.

## Result

Three functions (taken from the vendored-crates-lead part list) equal one compiled body outside relocation fields
(`census.py`, [census.json](census.json), [offline.log](offline.log)):

| Address | Bytes | Raw-equal | Relocation fields |
| --- | ---: | ---: | ---: |
| 0x170c820..0x170cdd7 | 1463 | 1275 | 50 |
| 0x24939b0..0x2493f67 | 1463 | 1268 | 50 |
| 0x2493f70..0x2494527 | 1463 | 1268 | 50 |

Function: `h2::proto::streams::streams::DynStreams<B>::send_reset` (h2 0.3.26). Registered as three new windows,
4,389 bytes, `node115-vc13-h2-send-reset-*` in
[dep-vendored-crates-p13.json](../../byte-windows/dep-vendored-crates-p13.json) (`census.py --register`). None of the
extents was registered before, and `overlaps.py` prints no overlap.

One compiled body serves all three copies. The copies are different monomorphizations (different `B`): each has 35
distinct relocation destinations and only 24 are shared by all three, so their callees differ. Relocation fields are
excluded from the comparison; their destinations in #115 are recorded (`target_destinations`) but not checked.

## Observations in #115

- Each copy has one direct caller (rel32 call scan in offline.log, a scratch tool, observation only): 0x16ecf3c,
  0x2a7f099 and 0x2b4a574.

## Build

`build.sh` compiles `harness/` (an axum 0.6.20 server over hyper 0.14.29 and h2 0.3.26, locked, tikv-jemallocator,
rustc 1.95.0, release) with two codegen units for the harness crate and `-C save-temps`; `census.py` takes the
send_reset instance from the post-ThinLTO objects. The unit count was picked by a sweep that is not recorded here; only
the two-unit build in offline.log is evidence. It is a property of this build, not a claim about how the target was built.

## Reproduce

```
bash research/work-items/RE-002-node115-part-vendored-crates-13-h2-send-reset/build.sh "$TMPDIR/sr"
python3 -B research/work-items/RE-002-node115-part-vendored-crates-13-h2-send-reset/census.py "$TMPDIR/sr/target/release/deps"
python3 -B research/work-items/RE-002-node115-part-vendored-crates-13-h2-send-reset/census.py
```

The last command needs only the committed `bodies.bin`, `census.json` and the target.
