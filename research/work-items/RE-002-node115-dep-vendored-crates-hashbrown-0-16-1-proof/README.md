# RE-002 #3929 · Two hashbrown 0.16.1 cleanup paths on node #115

Linux x86-64 ELF VAs, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Tested base `9bb25687dd3dbc774a2d3ac010f348e82793d54c`. Static only.

## Evidence

Can the locked [Wave 21 hb16 lane](../RE-002-node115-indexmap-hashbrown-wave21-census/harness/hb16/)
explain callers outside the [LRU](../RE-002-node115-hashbrown-lru-link/)
and [table](../RE-002-node115-hashbrown-wave21-link/) matches?
The catalogue already covers 0x24e7690 and both 156-byte helpers.
No seed was used as a boundary. The [log](offline.log) gives complete FDE
hashes, in-range direct branch checks and relocation rows in decimal
offset/type/addend and hexadecimal destination order.

* **New exact caller at 0x24ae7b0.** The compiler's drop_in_place for the
  lane's Holder matches 134/168 bytes before placement and 168/168 after
  all nine fields, without masks. It passes base + 8 to 0x24e7690, then
  tests the mask at base + 16. On the nonempty allocation path it subtracts
  the aligned bucket span from the control pointer before tail deallocation.
  LSDA 0x2208ac sends the LRU call's unwind to 0x24ae82e, which passes
  base + 8, base + 40, size 16 and alignment 16 to 0x2a349b0.
  Redirecting that call to the other matched helper changes all four bytes.
* **Second caller at 0x5a8bec0.** The pointer loaded from [rdi] plus 0x6c0
  goes to 0x4ecece0 at 0x5a8bed2. LSDA 0x3eaf70 selects 0x5a8c035,
  which passes that same table and base + 0x6e0 with 16/16 to 0x4ef9360.
  The normal path checks the mask at +0x6c8. Its overflow branches use
  the same 2676:9 and 225:43 records as the cleanup helper.
  The 552-byte containing function has no source match claimed here.
* **Negative result at 0x4ecece0.** The same LRU destructor object goes
  from 311 to 347 equal bytes out of 362. All nine fields agree.
  Offsets 78 through 92 exchange a stack load and address calculation
  with a SIMD mask extraction and complement. Each pair preserves its
  internal order and uses separate registers. This supports a scheduling
  difference. No reordering is applied to the comparison. Both destructors
  pass 88 for the entry and two sentinel frees. Exploratory library CGU
  counts 2, 4, 8 and 32 still showed 51 raw differences, as did binary
  LLVM options -misched-postra-direction=bottomup, -misched-postra=false
  and -misched-prera-direction=topdown separately. One CGU yielded no
  additional close 362-byte candidate in the saved-object scan.

## Provenance and placement limits

The [inventory](../RE-002-node115-vendor-inventory/) and
[build record](../RE-002-build-provenance/provenance-115.json) agree with
the sole suffix at file offset 0x449db5. Relative relocations to the
full path give 35 descriptors and 24 distinct coordinates inside the
checksum-pinned published raw/mod.rs. The 2676:9 bucket increment and
2692:9 group-width addition have distinct overflow edges. Cargo.lock pins
the experimental lru 0.16.3 (MIT) and hashbrown 0.16.1 (MIT or Apache-2.0)
archives. Their hashes are logged. The workspace uses ThinLTO, opt-level 3,
checked overflow and tikv-jemallocator 0.6.0. ELF comments confirm compiler
and linker strings only. No local patch is needed for the exact path.
Private edits elsewhere, native lock, flags and concrete types remain unknown.

The verifier reads actual object RELA entries and writes S + A - P using
slot addresses for GOTPCREL. Placement is conditional on the known helper
VAs and slot assignments. It checks the dynamic memset and unwind symbols,
logs internal relative slot addends and leaves their implementations open.
For duplicate source coordinates it takes the closest descriptor to the
first helper's bucket location or the outer caller's bucket location.
The first LRU uses the prior packet's anchor 0x6431990. The closest of 62
empty records pointing to 0x450150 supplies both halves. This rechecks
known placements, without claiming independent prediction of every field.
Only the first LSDA call-site row of each caller is interpreted.

The exact wrapper is harness-named glue. Keep it as caller evidence pending
ownership review. The second destructor fails exact comparison. No new
dependency coverage or gates claimed. Next isolate the scheduling difference
in a source-built caller with the second aggregate layout.

## Offline replay

Python 3.12.3, pyelftools 0.32, Capstone 5.0.7 and Rust 1.95.0.
Use a fresh target directory with the locked crates cached. To populate
an empty cache first use cargo +1.95.0 fetch --locked --manifest-path
on the lane manifest. No executable is run. A second build timed out at
120 seconds and completed on retry. Both build roots gave identical logs.

```sh
set -eu
p=research/work-items/RE-002-node115-dep-vendored-crates-hashbrown-0-16-1-proof
q=research/work-items/RE-002-node115-indexmap-hashbrown-wave21-census/harness/hb16
make doctor
make verify
t=$(mktemp -d "$PWD/work/hb16.XXXXXXXX")
RUSTFLAGS='-C save-temps' cargo +1.95.0 build --offline --target x86_64-unknown-linux-gnu \
  --release --locked --manifest-path "$q/Cargo.toml" -p hl_w21_ihb_bin_hb16 --target-dir "$t" -j 2
archive=$(find "${CARGO_HOME:-$HOME/.cargo}/registry/cache" -name hashbrown-0.16.1.crate -print -quit)
python3 -B "$p/verify.py" "$t/x86_64-unknown-linux-gnu/release/deps" "$archive" > "$t/check.log"
cmp "$p/offline.log" "$t/check.log"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```
