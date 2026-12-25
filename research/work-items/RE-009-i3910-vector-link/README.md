# RE-009 #3910 · Snapshot vectors and root cleanup

Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
All addresses are ELF virtual addresses. This comparison advances twenty
existing Storage `rust-core` registrations. It adds no first-party code
or new text extents. The only new metadata ranges are the four root
FDEs and their four exception tables.

## Measurements

| Existing windows | Bodies | Linked Rust raw | Fixed outside RELA | Fields | Placed raw |
| --- | ---: | ---: | ---: | ---: | ---: |
| Lower snapshot vectors | 14 | 2,507/2,828 | 2,492/2,492 | 84 | 2,828/2,828 |
| Upper snapshot vectors | 2 | 370/404 | 356/356 | 12 | 404/404 |
| Lower root and child | 2 | 553/616 | 544/544 | 18 | 616/616 |
| Upper root and child | 2 | 561/616 | 544/544 | 18 | 616/616 |
| Total | 20 | 3,991/4,464 | 3,936/3,936 | 132 | 4,464/4,464 |

[The build log](build.log) records fresh, serial offline builds of the
[vector](../RE-009-i3910-a-snapshot-vectors/) and
[root](../RE-009-i3910-a-root-release/) probes. They use the current
`node115-db` sources, rustc 1.95.0, LLVM 22.1.2, ThinLTO, checked overflow,
16 codegen units and retained linker relocations. The two vendored
allocator configuration warnings are preserved. The rebuilt instructions
including linked displacements agree with both earlier `rebuilt.hex`
files. The extraction log records each function digest. The independent
replay rechecks the old excerpts byte for byte. Neither probe executable
nor the node was run.

[The compiler inputs](inputs.json) record the STT_FUNC symbols, linked
code, field offsets, kinds, names, source addresses, addends and root
exception metadata. [The comparison](comparison.json) preserves the
unplaced difference offsets, individual predictions, destination
witnesses, unmasked comparisons and controls. [The placed code](placed.bin)
uses `records[].source_offset`. [The metadata](frames.bin) uses
`data[].source_offset`. All source text differences are confined to
four-byte PLT32 and GOTPCREL fields with addend −4. The final comparison
uses no masks. No field refers to a literal or vtable.

## How the destinations were chosen

[The replay](replay.py) removes all twenty text bodies and the four root
FDEs and LSDAs before resolving any field. It also removes the entire set
of twenty FDE entries from its lookup table. It fills the held intervals
with `0x55` and then `0xaa`. Both runs must predict the same bytes and
the same witnesses. The scope provides existing addresses and lengths.
All disjoint reads must match a complete outside FDE. Original bytes and
earlier comparison reports are consulted only after both predictions.

1. Each 952-byte outer drop embeds the row stride, eight transfers to a
   recursive record destructor and three transfers to a vector drop. These
   edges independently assign twelve inputs. The four 2,099-byte L4
   producers link their short drops, vector cleanup, record and insert.
   The insert's wide cleanup establishes the stride. The path through
   `from_iter` and the indirect sort call links each stride to an upper
   short drop. All six transfers in each 187-byte short drop must agree.
   This reverses the direction used by the
   [earlier snapshot placement](../RE-009-i3910-snapshot-placement/),
   which matched the outer drops using vector candidates.
2. Lower recursive record references converge on `0x230af10`. Four
   disjoint runtime writers identify `0x5b1e430` as the upper copy.
   The high vector assignment assumes the nearest of those two copies.
   The linked 297-byte probe predicts both record bodies after binding
   recursion to the local entry. These witnesses have no new registration.
3. The builders at `0x269a1b0`, `0x4e34320` and `0x4e34ce0` agree on
   each root's normal and exceptional cleanup at offsets +0x905 and
   +0x9a8. No outside direct call identifies either isolated child.
   The writer census checks the existing update entry at `0x160b3a0`,
   its dynamic slot, the load at +0x34 and the subsequent call through
   RBP. Two 348-byte writers and one 260-byte writer qualify. Two outside
   316-byte child candidates share the probe's CFI and LSDA shape with
   the two held child intervals. The model takes the nearest qualifying
   writer to each root and the nearest child to that writer. Equal
   distances or duplicate assignments fail. This is a hypothesis about
   this link. The replay rejects every alternate writer and child by raw
   comparison. It uses no instruction bytes from the four held drops
   to choose the two pairs.
4. Disjoint linked witnesses from RE-002 identify `_rjem_sdallocx`,
   `panic_in_cleanup` and `rust_eh_personality`. Unique RELATIVE slots
   bind the calls and the personality. The named `_Unwind_Resume` jump
   slot identifies its PLT stub. Each field gets the chosen address
   plus the compiler addend minus the field address.

| Root | Optional child | Writer | Other child candidates |
| --- | --- | --- | --- |
| `0x26b16d0` | `0x23128d0` | `0x23378b0` | `0x3d95590`, `0x41c70d0` |
| `0x4e51090` | `0x5b269c0` | `0x582c300` | Same two candidates |

The third writer is `0x41d4490`. The upper role assignments also agree
with the [upper cleanup comparison](../RE-009-i3910-upper-root-drops/).
The 350-byte writer in the fresh root probe has a different extent from
all three writers. No writer implementation equivalence follows here.

## Root frames and controls

The separate unwind index supplies the four FDE addresses. The next
outside table minus the complete aligned compiler LSDA length predicts
each LSDA address. The next outside FDE supplies the shared CIE, checked
against the compiler CIE with the independently bound personality slot.
The three adjusted FDE fields are the CIE backlink, initial PC and LSDA
pointer. The four records match all 416 bytes. The four tables match all
136 bytes including alignment and all 16 call-site rows. No CIE or vector
unwind bytes are added to the registry.

[Offline controls](offline.log) reject 4,464 one-bit text changes, 552
one-bit metadata changes, 28 truncations, 924 malformed field or source
variants, 36 helper substitutions and 15 corrupted caller transfers.
All 132 one-field mutations pass the earlier mask alone and fail
unmasked equality. The disjoint reader rejects each held interval.

## Reproduce

From the repository root, with Python 3, Capstone 5 and the pinned
artifact, run the following. The Rust rebuild also needs Linux x86-64,
rustc and Cargo 1.95.0, the repository's path dependencies and a C
toolchain. Its private target directory uses a single Cargo job.

```sh
d=research/work-items/RE-009-i3910-vector-link
sha256sum -c "$d/sources.sha256"
python3 -B "$d/replay.py"
python3 -B "$d/historical.py"
python3 -B -m unittest discover -s tests -p test_storage_a_snapshot_vectors_115.py -v
python3 -B -m unittest discover -s tests -p test_storage_a_root_release_115.py -v
python3 -B "$d/capture.py"
(cd "$d" && sha256sum -c MANIFEST.sha256)
```

To regenerate the packet, `capture.py --record` writes the private build
inputs and `replay.py --write` writes the placed excerpts and comparison.
The capture check permits differing linker addresses only at the recorded
compiler fields. It checks their symbols and resolved targets in the fresh
image. The archived build was extracted with `--built` from the serial
commands in the log.

[The historical check](historical.py) verifies both old verifier hashes,
including the vector verifier used as `BASE` by the root verifier.
It checks the active records, reconstructs both original shards from
`prior_candidate`, checks their original digests, runs the vector census
and replays both archived root comparisons. The archived scripts alone
expect the original live shard contents. The old root report also pins
earlier revisions of `snapshot_root.rs` and the hash writer source.
Use `historical.py` for the preserved evidence and `capture.py` for the
current Rust sources. [The historical log](historical.log) records these
checks and the seven focused tests against an isolated registration
overlay. No exclusive storage ownership, checkpoint behavior, whole
component equivalence or whole-ELF claim follows.

