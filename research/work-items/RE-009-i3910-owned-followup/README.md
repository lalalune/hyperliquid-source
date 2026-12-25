# RE-009 #3910 · Owned open and I/O error cleanup in one Rust link

Linux x86-64 node #115 only, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

## Result

At `0x57c6530` the unchanged [reference checker](../RE-009-i3910-storage-reference-check/verify.py)
accepts **88 of 90** references in the 2,948-byte opener. All 86 matches
in the [prior build](../RE-009-i3910-owned-reference/README.md) survive.
The two gains are direct calls to `drop_in_place::<std::io::Error>`
at `+0x74c` and `+0x986`. The new 206-byte cleanup matches `0x57e1970`
outside its five relocation fields. Four of those fields refer to
`_rjem_sdallocx` and one to `_Unwind_Resume`. All five pass the symbol check.

The two remaining calls at `+0x800` and `+0x84d` still resolve to
`0x51df460`. Rust emitted a 922-byte B-tree iterator helper where the
node has 938 bytes. The other build in the previous packet has the
matching iterator behind a different call graph. Its bytes and fields
are excluded here.

The placement test separately predicts every caller byte, including
the two operands with different compiled callees. It reuses the
[disjoint resolver](../RE-009-i3910-owned-placement/README.md). The
caller stays hidden until the operand predictions are fixed. All
90 placements, the 32-byte CIE, 84-byte FDE and 228-byte LSDA agree
with the captured ELF. This caller already had a placement result.
No new byte window, coverage increase or milestone is proposed.

## What changed in the compiler input

[consumers.py](consumers.py) keeps the guarded core opener, the
RocksDB 0.21.0 Rust binding, the EVM guard and the existing panic
source coordinates. The new user builds an Arc-backed hub over
Exchange and RPC. It retains the repository's survivor, weak-owner,
put and get exercise through the last owner drop. The original
`#[global_allocator]` declaration for `tikv_jemallocator::Jemalloc`
moves into a separate Rust library. Rust 1.95.0 compiles two codegen
units for the bin with ThinLTO and overflow checks. This is a
sufficient compiler context. It leaves the original crate boundaries,
build flags and source spelling unknown.

| Rebuilt graph | Accepted caller fields | Key observation |
| --- | ---: | --- |
| Chosen hub and allocator library | 88/90 | 206-byte cleanup and 643-byte vector collector |
| Same hub with allocator in the bin | 86/90 | 170-byte cleanup |
| Hub builder without survivor exercise | 87/90 | 639-byte collector at `+0x30c` |
| Directory metadata consumer with allocator library | 88/90 | Independent retention of the same two gains |
| Typed core and EVM homes with the hub | 88/90 | Both owner opens survive in the link |

[graph.py](graph.py) supplies the last control. It retains
`OwnedDbOpenConfig::for_profile` for both profiles, the distinct shard
groups and cache settings, and a real Rust RocksDB open for each
profile. The EVM consumer uses a path reference. The measured window
in this packet is the core opener alone. The other consumers test
compiler context. No runtime behavior is asserted.

## Evidence and controls

* [records.json](records.json) contains the complete caller.
  [drops.json](drops.json) contains its I/O cleanup. The comparison
  zeroes the listed four-byte reference fields for each code hash
  and checks each referent separately.
* [objects.json](objects.json) retains the original post-ThinLTO ET_REL
  text, RELAs and frame information. [calls.json](calls.json) retains
  the compiler symbols, unlinked and linked text for the caller and
  both directly called helpers. [proof.py](proof.py) follows the four
  real PLT32 edges and checks the resulting rel32 displacements in
  one inspection ELF.
* [controls.json](controls.json) preserves all four alternate records.
  [check.py](check.py) replays the comparison and the disjoint placement
  with the previous producers for the other packed frame members.
  It rejects changed destinations, field removal, changed hashes,
  changed linked calls, frame mutations and a substitution of the earlier
  170-byte cleanup. See [replay.log](replay.log).

## Offline reproduction

From the repository root, with the pinned node available, run

```sh
p=research/work-items/RE-009-i3910-owned-followup
(cd "$p" && sha256sum --check --quiet MANIFEST.sha256)
sha256sum --check --quiet "$p/inputs.sha256"
python3 -B "$p/check.py"
```

For a Linux rebuild use the Rust 1.95.0 toolchain, the offline Cargo
cache and the [owned-reference prerequisites](../RE-009-i3910-owned-reference/README.md).
[build.log](build.log) records the five fresh links with the retained
dependency outputs from that packet on Boat. Omitting the second
argument rebuilds those dependencies from the same locked inputs.

```sh
p=research/work-items/RE-009-i3910-owned-followup
bash "$p/build.sh" work/owned-followup
# Or reuse the previous private dependency build in work/owned-reference
bash "$p/build.sh" work/owned-followup-cached work/owned-reference
```

The native RocksDB archive is empty. The linker permits unresolved
native symbols for inspection. Do not run the links. No captured
binary, rebuilt binary, fixture or network was used at runtime.
