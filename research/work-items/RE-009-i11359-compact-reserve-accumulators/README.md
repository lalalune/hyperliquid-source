# RE-009 · #11359 · Recover both field orders of the compact reserve accumulator map

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

Slot 36 binds Exchange +0x4038 to the jump at 0x430a330.
The raw map visitor 0x3c69bc0 matches the #115 two-span template
with stride 80 and value offset 8. The map's children are the
ordered key stream, shared value branch and LE64 count. The static
checker verifies the selected indexed functions, descriptors,
indirect target slots, constructor and option constants.

## Observed field order

Offsets below are relative to a row including its key.

| Path under 36 | Source | Writer |
| --- | --- | --- |
| 0 | +0 | qword |
| 1.0 | +56 | qword |
| 1.1 | +64 | qword and no-write sibling |
| 1.2 | +72 | raw eight bytes |
| 1.3.0, 1.3.1, 1.3.2 | +8, +16, +24 | raw eight bytes each |
| 1.3.3 | +40 | optional packed time, followed by presence qword |
| 1.3.4 | +32 | qword |
| 2 | descriptor +24 | count |

0x430a160 visits four groups in value-relative order +48, +56,
+64, +0. Its last child reaches 0x3d2afa0, visiting +0, +8, +16,
+32, +24. The three nested raw words and outer raw word all reach
0x1419900 directly or via a thunk. Their bit patterns survive
unchanged. The dword test at 0x4513377 suppresses an absent clock's
payload and leaves its marker in the stream.

## Controls and limits

A wrapped three-row ring distinguishes every column and retains
negative zero. Mixed and all-absent clocks, stale padding, an empty
map, duplicated keys and incomplete buffers are checked separately.
This projection does not infer business-level field names or
interpret the four raw words. Nonempty tree storage is unsupported.

## Replay offline

Run at the repository root. The [selected output](offline.log) records the
tested parent, Rust input hashes, validator result and focused tests.

```sh
p=research/work-items/RE-009-i11359-compact-reserve-accumulators
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/check.py"
CARGO_BUILD_JOBS=2 cargo +1.95.0 test --locked --offline --manifest-path src/hl-node/Cargo.toml --test checkpoint_root
```

These are static checks and synthetic materialized images. Local engine
state still supplies no #115 captures. No digest is returned for an
incomplete report, and no live replay or acceptance gate is claimed.
