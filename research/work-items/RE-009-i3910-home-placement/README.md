# RE-009 #3910 · Placement of checkpoint discovery, selection and pruning

Component `storage`, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Rust probe build base `7f21f18d2f99514a8d8d5c84635931ecb883bada`.
The same checked inputs also replayed at
`aaac342c65c30708486094865178555186b1479f` on
`b2b3c16216364e1ee9e94faa747090795201b5b4`.
The bounded question is whether the compiled operands of five existing
windows can be placed using evidence outside their bodies. All ranges
are linked ELF virtual addresses with exclusive ends.

## Evidence

Change types: non-ui

Proof of change: [The scanner](../RE-009-i3910-home-scan/),
[selector](../RE-009-node115-checkpoint-scan-errors/),
[Wave 4](../RE-009-i3910-storage-relocations-wave4/) and
[prune](../RE-009-i3910-checkpoint-prune/) left 336 masked fields.
The new placement reconstructs all 343 original fields, including the
seven Wave 4 placements. Equality improves by 1,236 bytes over that
baseline. All five FDEs compare exactly with zero residual masks.
The five ranges already existed. No new ranges or gate are requested.

| Range | Unlinked equal | Previous equal | Placed equal | RELAs | FDE / LSDA bytes |
| --- | ---: | ---: | ---: | ---: | ---: |
| 0x25d3f20..0x25d4cab | 3,069 | 3,069 | 3,467/3,467 | 102 | 84 / 204 |
| 0x38c51f0..0x38c56e4 | 1,130 | 1,130 | 1,268/1,268 | 37 | 84 / 68 |
| 0x4468c20..0x4468e26 | 448 | 476 | 518/518 | 18 | 80 / 36 |
| 0x4468e30..0x44699c0 | 2,632 | 2,632 | 2,960/2,960 | 84 | 84 / 160 |
| 0x59ffa30..0x5a007bb | 3,137 | 3,137 | 3,467/3,467 | 102 | 84 / 204 |
| Total | 10,416 | 10,444 | 11,680/11,680 | 343 | 416 / 672 |

Test results: Two offline Rust builds and two static replays on Linux
x86-64 produced identical compiler excerpts (SHA-256
`9751d6470eca6bd5218c72d25276c13f170306064f72b10cecb1bcdacc4b14f2`).
Each replay erased all five ranges before prediction, once with
zero and once with 0xcc. The predictions and witnesses agreed. The
verifier rejects a low-bit flip at each of 11,680 code positions, both
end truncations, 343 individual field shifts, 1,464 alternative symbol
bindings and corruption of each checked frame or exception byte.

Runtime logs: [validation.log](validation.log) records commands, input
hashes, tool versions and results. [probes.json](probes.json) retains
the unlinked compiler sections, RELA fields, symbols, FDEs and exception
tables. [bindings.json](bindings.json) holds every destination, disjoint
instruction bytes, differences, masked helper comparisons, caller edges
and controls. [placed.bin](placed.bin) contains only computed caller bytes,
in table order. No captured executable, probe or network service ran.

## Implementation and comparison

[extract.py](extract.py) uses only the Rust object files.
Each caller is one complete STT_FUNC section. Roles
follow first occurrence of each distinct compiler symbol in RELA order.
The assignments follow the Rust statements and the referenced helper or
constant shapes. Each field is stored as `[offset, type, addend, role]`.
[replay.py](replay.py) verifies every direct E8 and RIP-relative operand.
For types 2, 4 and 9 it writes `S + A - P` as a signed little-endian
32-bit value. S is the predicted code, data, PLT or GOT address, A the
object addend and P the field VA. The lazy-state loads include addends
20 and 4 for the +24 and +8 subfields. No instruction bytes are repaired.

The earlier work had already exposed the target references. The new
test withholds the five caller bodies during placement. The choice of
layout rules was informed by the earlier observations. Each rule is
tested by the final full-byte comparison. The verifier reads the earlier
scores only after calculating the predictions.

### Independently checked bindings

* The selector at 0x4468c20 and prune at 0x38c51f0 both call the scan.
  Their PLT32 targets follow from two other calls at 0x38c42bb and
  0x38c5908. The selector's own caller is at 0x3c12847. The dispatch
  at 0x4d98d59 reaches prune through a GOT slot. The selector FDE at
  0x12a4cb8 resolves to the 36-byte LSDA at 0x33a6f8. All five CFI
  streams agree after resolving the CIE, body and LSDA pointers at
  observed metadata positions. The common CIE at 0x103d604 uses the
  unique personality slot for 0x5cad7b0. This checks metadata contents,
  leaving independent placement of the exception sections open.
* [peers.json](peers.json) binds 17 registered helper ranges. The
  verifier checks their source bytes under their own existing masks
  and reads the dynamic relocation table. The memcpy GLOB_DAT and
  _Unwind_Resume PLT bindings come from named imports. Two separate
  [Rayon collect objects](../RE-009-abci-batch-collect/) supply the
  usize formatter symbol. Both use 0x64df6c8. A second slot reaching
  the same function would give a different displacement.
* Accepted rows have stride 32. Rejected references have stride eight.
  Their grow_one helpers at 0x43bbe20 and 0x16a0650 have these immediates
  and alignment eight. Of 43 GOT slots resolving to the first helper,
  42 have decoded indirect calls elsewhere. The remaining slot is
  0x64e5fa0. Its neighbours have disjoint calls at fields 0x2508d2a
  and 0x25f78c5, bracketing the earliest held-out use. Selecting the
  unclaimed alias is a linker-order inference. The other helper has
  a unique slot.
* Callers at 0x44681e0 and 0x38c56f0 independently identify the lazy
  state at 0x64f01c0. The neighbouring maintenance body at 0x38c40f0
  uses 0x64f0190, the timestamp at 0x7a1462 and the same Once table
  at 0x63fe250. The table header, two relocated methods, initializers,
  state offsets and once.rs:219:20 are checked. Unique literals are
  located by their actual compiler payloads in .rodata.
* The builders at 0x25d3e50 and 0x59ff960 each select their local
  home and owned-string Display pair. The body at 0x4468b70 supplies
  the outlined scan's owned-string and borrowed-string pair. Vec
  Debug instantiations are filtered through their element vtables.
  The String and borrowed-String adapters are 20 and 23 bytes.
  Each selected BTreeSet formatter calls an entries loop formatting
  the same String as the Vec. The BTreeMap destructor calls the
  corresponding dying_next twice. These checks disambiguate lookalike
  helpers and retain their candidate lists in the machine record.

### Layout assumptions

The nearest complete disjoint FDE matching a Rust template is used
where several copies remain. This applies to split, clone, map cleanup,
some Display and error paths, vector drops and insertion sort. Several
choices are cross-checked by calls from 0x38c40f0 and 0x38c56f0. The
String iterator destructor is nearest to the collector's own iterator
cleanup, called twice from 0x3d5dab0. The upper map destructor has two
valid dying_next callers. The closer one is 0x524ebc0. The clone
helper's own cleanup uses the other copy at 0x51b6100.

The map.rs:306:46 Location follows the clone's Location by one 24-byte
record in each group. The next higher db/src/db_home.rs:21:24 record
selects one of the three [known copies](../RE-009-i3910-storage-locations/).
The probe's own directories call has a different source path and line.
The placement checks the selection of the target record. Source
locations remain different.

## Reproduce

Use Linux x86-64 with a populated offline Cargo cache, rustc 1.95.0,
GNU ar 2.42, Python 3.12.3, Capstone 5.0.7 and pyelftools 0.33.
For replay alone, run from the repository root.

```sh
p=research/work-items/RE-009-i3910-home-placement
python3 -B "$p/replay.py" --registry
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

For fresh builds, the following commands use the prior locked manifests,
release ThinLTO, checked overflow and saved scan objects. The prune probe
uses the split order rlib, eight caller codegen units and import limit
100. Only the previous scripts' job counts are reduced in scratch.

```sh
set -eu
root=$PWD
p=$root/research/work-items/RE-009-i3910-home-placement
t=$(mktemp -d "$root/work/home-placement.XXXXXXXX")
mkdir -p "$t/work" "$t/research/work-items/localbuild"
ln -s "$root/src" "$t/src"
cd "$t"
for name in RE-009-i3910-home-scan RE-009-node115-checkpoint-scan-errors \
    RE-009-node115-checkpoint-home-selection RE-009-i3910-checkpoint-prune \
    RE-009-node115-abci-maintenance-identity; do
    ln -s "$root/research/work-items/$name" "research/work-items/$name"
done
d=research/work-items/localbuild
for file in scan.rs paths.rs; do
    ln -s "../RE-009-i3910-home-scan/$file" "$d/$file"
done
for file in order.rs prune.rs; do
    ln -s "../RE-009-i3910-checkpoint-prune/$file" "$d/$file"
done
sed 's/CARGO_BUILD_JOBS=5/CARGO_BUILD_JOBS=1/' \
    research/work-items/RE-009-i3910-home-scan/build.sh > "$d/build.sh"
sed 's/-j4/-j1/' research/work-items/RE-009-i3910-checkpoint-prune/build.sh > "$d/prune.sh"
unset CARGO_TARGET_DIR
export CARGO_NET_OFFLINE=true CARGO_BUILD_JOBS=1
for tag in a b; do
    bash "$d/build.sh" "$tag" scan
    bash "$d/build.sh" "$tag" exact
    bash "$d/prune.sh" "work/prune17$tag"
    python3 -B "$p/extract.py" "work/checkpoint13-scan-$tag/objects" \
        "work/checkpoint13-exact-$tag/objects" "work/prune17$tag/split" > "probes-$tag.json"
    (cd "$root" && python3 -B "$p/replay.py" --registry --probes "$t/probes-$tag.json")
done
```

## Results and limitations

The caller matches use multiple build contexts. The direct Rust probe
and the separately built callee templates differ for some helpers.
For example, marker emits 406 bytes against 403, BTreeSet Debug emits
896 against 181 and the collector emits 478 against 486. The 61-byte
home formatter has 22 differing bytes outside its own RELAs. The
outlined dying_next has 769 such differences. `probe_helpers` retains
the extents and comparison results even where another compiler profile
does match. The probe's six-byte external wrappers for scan and retry
only preserve the call boundary.

This result establishes five exact caller placements under the listed
layout choices. The original workspace, simultaneous helper compilation,
type identities, all transitive relocations, data, filesystem races and
whole-image equivalence remain unresolved. Next recover one compiler
context that emits the matched scanner and its 403-byte marker together.
