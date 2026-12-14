# RE-002 · IndexMap shared and mutable lookup sites

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

Six complete FDEs from [Wave 3](../RE-002-node115-thinlto-wave3-census/)
and [Wave 13](../RE-002-node115-wave13-monomorph-census/) improve from
1,024 to 1,109 equal bytes. All 24 fields are placed. No new interval
or helper is credited.

| Start | Bytes | Compatible method | Hash | Lookup | Panic site |
| --- | ---: | --- | --- | --- | --- |
| 0x2b6e470 | 205 | get | 0x2b6e540 | 0x26fe810 | 0x644ac08 |
| 0x47167f0 | 144 | get | 0x47172c0 | 0x3ed2a10 | 0x6493b30 |
| 0x4716880 | 205 | get | 0x4717440 | 0x3ee6c20 | 0x6493b30 |
| 0x4716a30 | 205 | get | 0x4717440 | 0x3ee6c20 | 0x6493b30 |
| 0x4717150 | 145 | get | 0x47172c0 | 0x3ed2180 | 0x6493b30 |
| 0x4717a10 | 205 | get_mut | 0x4717440 | 0x3ee6c20 | 0x6493b48 |

## Evidence

The [probe](probe.rs) adds a vector payload to the public IndexMap
2.10.0 [layout matrix](../RE-002-node115-indexmap-raw-groups-link/probe.rs).
All three pairs of shared and mutable compiler sections have identical
unlinked bytes and field layouts. The source locations differ.

* Exclude the six measured FDEs and the two [earlier methods](../RE-002-node115-indexmap-entry-sites-link/)
  at 0x47177c0 and 0x4717070 that used this group as evidence. Only
  outside references can supply the assignment. Use the nearest visible
  IndexMap descriptor from map.rs line 762 or 820 to choose between
  shared and mutable access. The caller of the predicted mutable access
  loads r13 from the returned reference, advances by 24 and 64 bytes
  and can branch directly to a path writing through r13 minus 88.
* Use the nearest compatible hash and inspect preceding hashes within
  96 bytes of each outside search. The [report](linked-comparison.json)
  includes 58 such pairs and distinct caller counts for every candidate.
  The 205-byte cases have either one candidate paired with the hash or
  a two-to-one majority. The 145-byte case has a 39-to-one majority.
* The 144-byte case has two plausible targets. The outer caller reads
  a 32-bit tag and a word at offset eight. Use the inlined search
  closest to this outer caller. It belongs to a group of three with
  the same indexed word load after their searches. This is a separate
  locality hypothesis. The other destination has four outside users.
* The compiler fields are masked only when locating helper candidates.
  Every caller byte is scored. All 65 alternate assignments, 24 shifts
  by eight and 1,109 single-bit changes fail. The [field report](partial-comparison.json)
  has no remaining gaps. These matches do not determine original Rust
  types or the exact package version.

## Offline replay

Follow the [raw table procedure](../RE-002-node115-indexmap-raw-groups-link/README.md#offline-replay)
through library selection using Rust 1.95.0, Python 3.14, pyelftools 0.33
and Capstone 5.0.7. Keep the same shell variables and repeat with a fresh
build root. Neither executable is run.

```sh
set -e
packet=research/work-items/RE-002-node115-indexmap-vector-reads-link
(cd "$packet" && sha256sum -c MANIFEST.sha256)
mkdir -p "$tmp/dual"
rustc +1.95.0 --edition=2021 --target "$target" -L dependency="$tmp/build/release/deps" \
  --crate-name indexmap_probe -C opt-level=3 -C overflow-checks=yes -C lto=thin -C save-temps \
  --extern indexmap="$lib" -L dependency="$deps" --out-dir "$tmp/dual" "$packet/probe.rs"
python3 -B "$packet/rebuild.py" "$tmp/map-registry.json" "$vd" "$tmp/harness" "$archives" "$deps" "$tmp/dual"
```

The [offline log](offline.log) records both reruns.
