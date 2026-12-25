# RE-002 #3929 · ruint bounds checks and formatter tables

RR04 ELF integration. Foundation allocation, vendored-crates dependency.
Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference f797e81e53. Static only. All ranges below use ELF VAs, end exclusive.

## Evidence

Can the linked dependency explain all the ruint panic Locations, including
the short subtraction path and the two copies used by each writer?

[records.json](records.json) lists 132 target records across 11 path
addresses and 32 distinct (path, line, column) tuples. Start at eight-byte
aligned .data.rel.ro RELATIVE slots with no other relocation touching the
24-byte extent. Require a zero word followed by a u64 path length 1–399
and u32 line 1–99999 and column 1–4999. The path must be a .rs file under
the observed z_vendor/ruint/src/ prefix. This selects, for example,
0x63f4668 (algorithms/mul.rs 73:24) and 0x63f52d8 (bits.rs 180:30).
Require the same bytes, full path and slot in a linked probe, an absolute
source relocation resolving to that path and a decoded LEA on each side.
The xref search scans .text displacements then decodes seven-byte
RIP-relative LEAs from FDE starts. Other addressing forms are outside scope.

All 3,168 stored bytes agree, including 1,056 zero pointer bytes.
Target path addends and the remapped build prefix are observed inputs.
The [partition](../RE-002-node115-data-objects/) had zero bytes compared
for 109 of these records (2,616 B), and all 24 for the other 23. That
is a historical baseline, not an estimate of current unique coverage.
Only these 132 data windows are registered. [probe.bin](probe.bin) packs
32 compiler records once each. No credit for caller bodies, tables or GOT.

## Implementation and comparison

The [probe](probe.rs) uses public ruint 1.20.0 arithmetic, conversions,
formatting and serde. The lock delta against the
[serde census](../RE-002-i3929-ruint-serde-census/harness/) fixes the
crate checksum and records the resolver changes. These are probe choices.
The comparison does not determine the node's complete lockfile.

| Linked build | Paired caller FDEs | Raw equal bytes / compared | Fields | Paired LEAs | Locations with paired caller |
|---|---:|---:|---:|---:|---:|
| [64 through 512 bits](offline.log) | 60 | 43,355 / 45,444 | 555 | 193 | 102 |
| [Omit the 512-bit exercise](narrow.log) | 60 | 34,248 / 36,213 | 521 | 181 | 90 |

Of 157 target FDEs with 318 LEAs, the builds share 59 paired callers.
The first alone has 0x1437400 and the second alone has 0x43be000. No
paired caller is raw equal. Both have 58 equal unwind comparisons and
two with CFA padding differences. Require identical FDE extent, matching
LEA offset and equality outside four-byte compiler PC32, PLT32 and
GOTPCREL fields. Retain the lowest source VA among passing candidates per
target. F lines give source, target, exclusive end, FDE, unwind result,
raw count, body hashes, offset/type pairs and probe name. G and P lines
give GOT and other operand destinations with field sites. H lines compare
helpers separately. Some are also callers. The first build follows 278
uses of 15 GOT slots through three imports, eleven matching functions and
a matching 512-byte reciprocal table. Its 16 direct references reach
seven function pairs, six matching. The other 56 .rodata references are
classified only. Imports are checked by name.

The 0x43bfc80 mul_mod_by_ref call at 0x43c01e2 selects sub_x86_64.
Including the 512-bit exercise gives a 176-byte helper with eight limbs.
Without it, the linked helper matches 88/96 raw bytes at
0x43be000..0x43be060. Its only two fields, +80 and +92, select
0x6487760 (algorithms/mod.rs 169:51) and 0x64df620 → 0x1680cbf
(panic_bounds_check). That path uses 0x64e0a98 and 0x64df6b8, reaching
matching Display and panic_fmt bodies. This corroborates the
[prior placed helper](../RE-002-node115-ruint-serde-link/) using actual
linked operands. No new code registration.

Four 32-byte fmt::Error Debug tables and four 48-byte StackString
writer tables have matching storage and all 16 method pairs agree outside
their fields. Each write_fmt adapter loads a second 48-byte table and
jumps through 0x64df6f0 to core::fmt::write. The second table shares
write_char and write_fmt. Its write_str differs in address in both
builds and the node. The method and both of its Location fields match.

| First table | Adapter | Second table | Second write_str |
|---|---|---|---|
| 0x64440e0 | 0x2a91700 | 0x644a780 | 0x2b41450 |
| 0x64878e0 | 0x41c6d10 | 0x6482608 | 0x41c8fd0 |
| 0x649fb28 | 0x50ed240 | 0x64a1dc8 | 0x5100f90 |
| 0x64bf658 | 0x5be1ca0 | 0x64bf430 | 0x5be1e00 |

## Reproduce

From repository root with cached locked sources, GNU patch, rustc and
Cargo 1.95.0, Python 3.12.3, Capstone 5.0.7 and NumPy 2.3.5.
ThinLTO, overflow checks, opt-level 3 and retained link relocations.
No probe or captured binary runs.

```sh
p=research/work-items/RE-002-i3929-elf-ruint-locations
(cd "$p" && sha256sum -c MANIFEST.sha256)
for d in work/ru-a work/ru-b; do
  bash "$p/build.sh" "$d" full
  bash "$p/build.sh" "$d" narrow
  python3 -B "$p/check.py" "$d" >"$d/full.log"
  python3 -B "$p/check.py" "$d" --narrow >"$d/narrow.log"
  cmp "$p/offline.log" "$d/full.log"
  cmp "$p/narrow.log" "$d/narrow.log"
done
for n in full narrow; do cmp work/ru-{a,b}/"$n"; done
```

Both independent pairs are identical. Use --register on the full run
to regenerate the records, probe slice and shard via the repository
Location emitter. Controls reject truncation, unmasked code mutations,
missing or displaced slots, shifted addends, shifted paths and each
nonpointer byte mutation. The 176-byte mismatch remains in the log.
Whole-ELF identity stays open. Next isolate the remaining bytes.rs
callers, where 18 Locations lack a paired full-build caller.

## Rebuild on 2026-12-22

The probes were built again in another checkout and on another machine
before registration on current main. The checkout path is part of the
probe's strings, so its file digest and link addresses differ from the
first build described above. The checker therefore prints the probe
digest without requiring one, finds probe functions through their pairs
instead of fixed probe addresses, and no longer requires an exact number
of raw-equal bytes in relocation fields. The logs hold this rebuild, so
raw counts in the text above can differ from them by accidental matches
inside relocation fields. All object bytes, pointer slots, nonrelocation
comparisons, helper results and controls are unchanged.
A second checkout at a different path will print other probe addresses,
so compare its log with these in the target columns only.

## Withdrawn windows on 2026-12-23

1 of the objects verified here had meanwhile been registered by other
packets on main. `withdrawn.json` lists each address with the window id
that covers it. The checker still compares all objects, but registers
only the others, so the counts above and in the log are comparison
counts and the registry shard is 1 windows smaller.
