# RE-009 #3910 · Owned open and its cleanup calls in one Rust link

Linux x86-64 node #115 only, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

The [unchanged reference checker](../RE-009-i3910-storage-reference-check/verify.py)
accepts **90/90 references** at `0x57c6530`. The
[prior producer](../RE-009-i3910-owned-reference/README.md) had 86.
The four gains are two direct calls each to the 206-byte I/O error
cleanup and the 938-byte B-tree iterator. Every previously accepted
reference survives with the same operand position, relocation kind,
comparison delta and node destination.

All four helpers below come from the caller's link. Their own 30
references also pass. [records.json](records.json) contains the caller.
[helpers.json](helpers.json) contains the separate helper records.

| Node address | Rust producer | Bytes | Accepted fields | Operand offsets in caller |
| --- | --- | ---: | ---: | --- |
| `0x57c6530` | Owned core DB open | 2,948 | 90/90 | Parent |
| `0x57e1970` | Drop of `std::io::Error` | 206 | 5/5 | `+0x74c`, `+0x986` |
| `0x51df460` | `BTreeMap::IntoIter::dying_next` | 938 | 8/8 | `+0x800`, `+0x84d` |
| `0x5828940` | RocksDB `open_raw` | 238 | 8/8 | `+0x485` |
| `0x5b9ae60` | `Vec::from_iter` specialization | 643 | 9/9 | `+0x30c` |

## What the comparison proves

[proof.py](proof.py) takes the post-ThinLTO ET_REL caller, reads its
PLT32 references and selects the named compiler definitions. It also
reads those same symbols and six rel32 destinations in the final
inspection ELF. [calls.json](calls.json) preserves the raw and linked
text, unit names, link addresses and ELF digest. The I/O cleanup and
`open_raw` are in the caller's unit. The iterator and vector collector
are in another unit. No other link supplies any field of the chosen row.

[check.py](check.py) compares the text with only the listed four-byte
operands zeroed, checks each operand in the original classifier and
checks the actual linked call edges. Across the five records this
accounts for 4,973 bytes and 120 references. The classifier accepts
57 code references, nine data references, 47 symbols and seven source
locations. It makes no recursive claim about every transitive callee.

The existing [independent placement](../RE-009-i3910-owned-placement/README.md)
resolver uses the new [ET_REL capture](objects.json) and the unchanged
other producers of its packed frame groups. It predicts the caller's
operands with the caller hidden. The result agrees with all 2,948 bytes
without masks and with its 32-byte CIE, 84-byte FDE and 228-byte LSDA.
The helper records use the reference comparison. This packet adds no
registered byte windows, component credit or whole-node identity claim.

## Reconstructed build context

[consumers.py](consumers.py) retains the repository's Rust owned-open
and shard guards. It places the Exchange/RPC hub builder and the
surviving-handle, weak-owner, put and get exercise in a module.
The same `tikv_jemallocator::Jemalloc` declaration lives in a dependency.
The selected bin uses four codegen units, overflow checks and ThinLTO.
The source coordinates inherited from the earlier build are deliberate.
This result leaves the original module graph and production flags unknown.

[vendor.sh](vendor.sh) checks the source hashes before and after changing
only Rust inline annotations on a private RocksDB 0.21.0 copy. The four
functions are `open_cf`, `open_cf_descriptors_internal`, `to_cpath` and
`open_raw`. The last replaces the earlier probe's `#[inline(never)]`
with `#[inline]` so Rust can emit the monomorph in the caller's unit.

[compile.sh](compile.sh) first asks rustc for unoptimized bitcode and
uses the toolchain's `llvm-nm` to find the single `open_raw` definition.
In a new compilation the LLVM option
`-force-attribute=<compiler symbol>:noinline` keeps that call boundary.
The compiler specializes the read-write access argument and keeps the
238-byte function out of line. The discovery bitcode is excluded from
the link. The symbol comes from the Rust compiler alone. The build
does not edit compiler output or use a captured address as a build input.

## Controls

[controls.json](controls.json) retains the full alternate comparison
rows. All of the following were compiled from the same Rust inputs
with the stated differences.

* Moving the hub consumers to the bin root at four units keeps the
  2,948-byte parent and scores 88/90. The iterator is still 938 bytes
  but has different branches and relocation positions.
* Using five units with consumers at the root gives 89/90. The iterator
  matches but the vector collector shrinks to 435 bytes.
* Removing only the LLVM no-inline constraint from the selected graph
  inlines the C API call in the parent. [free.json](free.json) retains
  this rejected 3,060-byte caller with 95 relocations.

[replay.log](replay.log) reports the refusals after changes to every
destination, each row's field count or code hash, all six linked call
displacements, the frame data and three callee substitutions. The tests
retain the earlier failures. No selected row is assembled from the
alternate results.

## Offline reproduction

From the repository root with node #115 and the Python dependencies
available, run

```sh
p=research/work-items/RE-009-i3910-owned-open-link
(cd "$p" && sha256sum --check --quiet MANIFEST.sha256)
sha256sum --check --quiet "$p/inputs.sha256"
python3 -B "$p/check.py"
```

For a Linux rebuild use the dependencies described in
[owned-reference](../RE-009-i3910-owned-reference/README.md), the
offline Cargo cache, Rust 1.95.0 and its `llvm-tools-preview` component.
[build.log](build.log) records four fresh links on Boat with the
retained dependency build from owned-reference. The presentation log
trims trailing whitespace. The JSON captures preserve the raw results.

```sh
p=research/work-items/RE-009-i3910-owned-open-link
bash "$p/build.sh" work/owned-open-link
# Optional alternative using the existing dependency outputs
bash "$p/build.sh" work/owned-open-link-cached work/owned-reference
```

The native RocksDB archive is empty. These are inspection links with
unresolved native symbols allowed. Do not run them. The captured node
and the generated links were only read statically. Native behavior,
dynamic state, complete linker layout and whole-ELF parity remain open.
