# RE-002 · BTree map removal callers

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

The [independent comparison](linked-comparison.json) predicts 28
complete rust-alloc FDEs before target comparison. The separate
[finite report](finite-comparison.json) compares two or three possible
placements in each of 22 other FDEs. These [50 earlier IDs](input-ids.txt)
include 27 ThinLTO and 23 collections records. No Wave 20 IDs are claimed.

| Source method | Placement | FDEs | Before | After |
|---|---|---:|---:|---:|
| remove | independent | 21 | 6,763 | 7,391 |
| remove_kv | independent | 7 | 1,162 | 1,381 |
| remove | finite | 19 | 6,620 | 7,204 |
| remove_kv | finite | 3 | 507 | 599 |

## Helper reconstruction

The [replay](rebuild.py) checks every original section hash, byte
and relocation tuple. Resolve external definitions for the tracking
helper and panic data by symbol within the same Rust build. The first
collection lookup used a filter for leaf helper modules and missed
the map module. The lookup now selects the remove method itself.

The [prior tracking study](../RE-002-node115-btree-remove-link/)
provides the extent and digest of 137 leaf witnesses. Recheck each
of those FDEs. Only the leaf witness table is used. No prior trial
bindings, selected tracking destinations or previously linked
tracking body bytes enter the reconstruction.

Each compiler remove_kv_tracking section contains two calls to one
named leaf method. Group source aliases by hash and require their
relocation geometry to agree. For every .text FDE of the right
length, excluding measured callers and leaf witnesses, reject a
different prefix before the first call operand. Link both calls
against each of the 137 leaf addresses. Keep only complete unmasked
matches. The 16 compiler templates yield 61 helper placements.
For each caller take compatible placements in the preceding 16 MiB.
This build-specific range rule leaves 28 singletons.

## Separate panic data references

The Rust compiler emits two Location records and a 33-byte assertion.
Complete paths, lengths, line and column numbers and RELATIVE pointers
identify six copies for map/entry.rs line 614 column 42 and seven for
node.rs line 618 column 9. Seven literal addresses match exactly.

Exclude all 50 measured functions. Within 64 KiB, GNU objdump must
verify whole FDE boundaries, loads of all three compiler payloads
and indirect calls to the independently bound panic and unwrap_failed
slots. Eighty-three disjoint functions qualify. Every caller has one
through thirty witnesses, all agreeing on the same three addresses.

Native helpers, sysroot anchors, named dynamic imports and the unwind
stub use the [allocation and import checks](../RE-002-node115-thinlto-import-link/).
All fields start at zero and receive a signed four-byte displacement
equal to the predicted binding minus four minus the field VA.
The [independent archive](linked-code.bin) covers 8,772 bytes with
97 GOTPCREL, 84 PC32 and 31 PLT32 relocations. Every byte matches
the complete target FDE and the recorded digest.

## Controls and limits

Only the [finite archive](finite-code.bin) uses caller equality to
choose a destination. Nine callers have two trials and thirteen have
three. Each matches exactly once. The nearest matching helper fails
for 17 callers. The report retains each failed digest and mismatch
offset. A wrong call destination invalidates all 50 comparisons and
changes 107 independent and 41 finite positions. Substituting a
different complete entry.rs Location changes 74 and 60 respectively.
Helper and witness ranges receive no new credit. Original concrete
types, other dependencies and whole-node equivalence remain open.

## Offline replay

```sh
p=research/work-items/RE-002-node115-btree-map-remove-link
python3 -B "$p/rebuild.py" --objects work/target
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Both saved Rust 1.95.0 collections builds supplied their
x86_64-unknown-linux-gnu/release/deps through `--collection-deps`.
The second run used `--overlay work/target/w20-unattributed-a` and
`--cc work/ubuntu-gcc13/bin/gcc`. All four outputs repeated.
No captured program ran. Rust instructions retain their
[copyright](../RE-002-node115-std-census/rust-COPYRIGHT) and
[MIT license](../RE-002-node115-std-census/rust-LICENSE-MIT).
