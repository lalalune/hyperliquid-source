# RE-002 #11387 #3929 · Tracked Content deserialization

Foundation, vendored-crates. Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Repository base 46381636e5. ELF virtual addresses, exclusive ends.

Can one real Serde visitor account for both path adapters, the
[map and sequence probes](../RE-002-node115-json-tracked-seeds/)
and their shared [error handler](../RE-002-node115-json-error-path-link/)?

## Observations

| Complete FDE | Rust probe role | Equal raw | Equal outside RELA | Fields | LSDA bytes |
|---|---|---:|---:|---:|---:|
| 0x26ec830..0x26ec90b | path SeqAccess::next_element_seed | 187/219 | 187/187 | 8 | 40 |
| 0x26fc5c0..0x26fc771 | path TrackedSeed::deserialize | 389/433 | 389/389 | 11 | 48 |
| 0x1de45a0..0x1de4658 | JSON sequence | 165/184 | 164/164 | 5 | 16 |
| 0x1dbdb50..0x1dbdc43 | JSON map | 212/243 | 211/211 | 8 | 24 |
| 0x5c5ea20..0x5c5f008 | Track::trigger_impl | 1435/1512 | 1412/1412 | 25 | 76 |

Only the first two replace partial comparisons. Both live in the base
registry. Registration preserves the original HSE2 records. No new extent,
helper or twin credit. At 0x26ec8ad and 0x26ec8c2 the target compares and
writes tag 23 instead of the census candidate's 7. At 0x26fc653 and
0x26fc66b the tag is 22 instead of 6. Serde 1.0.229's own private
ContentVisitor exercises Content with 22 variants. It reproduces both
tag pairs without supplying a custom enum or discriminants.

Field +121 of the outer adapter reaches 0x1de45a0. Its +72 and the
map's +173 reach the same seed symbol at 0x26fc5c0. Both adapters
call through 0x64e4cc0 to 0x5c5ea20. The seed's nine signed dispatch
offsets at 0x5f3a18 and Track's nine at 0x946f18 agree with object
table relocation addends after subtracting the entry offsets.
No vtable binding is required for those two tables.

## Release and partition controls

The overflow Location at 0x6437850 points to
`z_vendor/serde_path_to_error/src/de.rs` line 1463 column 9.
The map uses 0x64229e8, `z_vendor/serde_json/src/read.rs` line 570
column 9. Compare suffixes, line and column only. Build paths differ.

| Trial | Path release | JSON release | Location lines | Outer / seed lengths | Sequence length |
|---|---|---|---|---|---|
| content | 0.1.17 | 1.0.152 | 1463 / 570 | 219 / 433 | 184 |
| newer | 0.1.20 | 1.0.152 | 1466 / 570 | 219 / 433 | 184 |
| later | 0.1.17 | 1.0.154 | 1463 / 597 | 219 / 433 | 184 |
| split | 0.1.17 | 1.0.152 | map 570 | 425 / 707 | unchecked |
| solo | 0.1.17 | 1.0.152 | 1463 / 570 | 219 / 433 | 466 |

Both release controls still qualify all five code bodies. Only the
first pair agrees with both source positions among those tested.
The split control changes the path crate from one to 16 codegen units.
The solo control removes the additional Vec<u64> reader, losing the
standalone call to has_next_element in the sequence. The positive build
also qualifies that 303-byte helper at 0x1dbe830 and two 36-byte
cleanup paths at 0x1dae190 and 0x26afff0.

## Reproduce

From repository root with fresh work/tracking-115/e and f on Linux
x86-64, rustc 1.95.0 (59807616e), Cargo 1.95.0, Python 3.12.3,
pyelftools 0.33 and the locked registry cache. MIT probe, upstream
licenses retained. The script stages the manifest and existing jemalloc
ABI fixture under work. Release opt-level 3, overflow checks, ThinLTO,
16 root units. Neither the probe nor captured code executes.

```sh
p=research/work-items/RE-002-json-content-tracking
(cd "$p" && sha256sum -c MANIFEST.sha256)
bash "$p/build.sh" e
bash "$p/build.sh" f
python3 "$p/track.py"
python3 "$p/track.py" --replay
python3 "$p/register.py"
```

[Offline results](offline.log) and [records](records.json) retain
per-mode symbol, extent, raw hash, field, CFI and LSDA checks.
[bodies.bin](bodies.bin) holds compiler sections, including failed
extents. The two builds must agree. Only four-byte PC32, PLT32 and
GOTPCREL fields are masked. CFI ignores trailing zero padding.
Replay checks both one-byte boundary shifts, omission of every
individual field and bit flips at the first and last fixed bytes
and the four distinguishing tag sites.

## Limits

Content is a compatible inference. The seed's deserialize_any at
0x2631fc0 compiles to 2155 vs 2298, error cleanup at 0x26ae8e0
to 258 vs 103, and peek_error at 0x1d75490 to 207 vs 102.
The original visitor, exact releases including 0.1.16, graph, global
partition, recursive helpers, external bindings, CIEs, runtime and
whole ELF remain open. No gate requested. Next test whether retaining
other JSON error paths changes all three missed callees together.
