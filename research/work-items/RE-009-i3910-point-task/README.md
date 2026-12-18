# RE-009 #3910 · Blocking archive point task

Storage, Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source base 41f4d1ae4d. ELF VAs throughout. Static comparison only.

## Evidence

The [earlier task packet](../RE-009-node115-archive-task-ownership/)
identified two distinct task tables but left both poll functions open.
This comparison covers one residual FDE in
[the storage list](../RE-009-i3910-storage-residual-fdes/). The first
RELATIVE in the point table at 0x6449510 selects 0x2b2be60. Its trailing
words are 0x420, 0x20 and 0x30. The range table at 0x64494c0 selects
0x2b230d0 instead. The selected FDE at 0x1180248 gives the exact extent
[0x2b2be60,0x2b2c4f1).

At 0x2b2c061 the code loads rcx from a RIP-relative address. Its
Location 0x644ab80 names db/src/block_reader.rs line 29 column 26.
The direct call at 0x2b2c078 reaches the registered 0x2698f40
[point lookup](../RE-009-node115-point-reader-shape/). The object
has a PLT32 at +0x219 naming BlockReader::point. The guard release
at +0x62e calls 0x2ab9190. The +0x6a field locates the switch table
at 0x604944. Applying the four compiler PC32 addends at this observed
base gives all 16 table bytes, with branches to 0x2b2bed7, 0x2b2bf17,
0x2b2c2ff and 0x2b2bf25. This checks table contents conditionally on
placement. The switch is outside the code count.

The compiler relocation at +0x62f resolves to the guard for the actual
block closure. Its 258 unlinked bytes equal the 1.53.1 stand-in closure
[guard object](../RE-009-i3910-storage-residual-rebuilds/) at file offset
135. This corroborates the stage layout with the archive row in place and
shows why this guard alone cannot identify the Tokio version. Both PLT32
fields at +0x73 and +0xcf in the guard name the same Stage destructor as
the poll. Both target calls reach 0x2ab3c40. This build emits 311 bytes
there against 236 for the registered destructor. Neither helper receives
new credit.

## Implementation and comparison

[build.sh](build.sh) uses the locked archive-joins probe, async reader,
actual archive row and synchronous BlockReader. In a scratch copy the
binary imports the existing reader as a module, allows inlining block
and marks point with track_caller. These properties preserve the direct
call while passing the extra Location. They are inferred build choices.
The probe's point callee itself is 653 bytes in each tree against 394 in
the target. Its separate [matched model](../RE-009-node115-point-reader-shape/)
has different error handling. The original module boundaries remain open.
The same build's range task calling scan is 1,665 bytes against 1,734.
Neither callee nor range poll is credited here.

With 16 units the probe emitted a five-byte raw::poll thunk. A single
unit at opt-level 3 yielded a 1,435-byte point poll, level 2 yielded
1,687 bytes and a 0xfe8 stack frame against 0xfd8. Two units at level 3
yielded 1,674 bytes with the Location load missing. Adding track_caller
and inlining block across the crate boundary gave 1,682 bytes with
a six-byte indirect call. The module build gives 1,681 in both trees.

One Tokio 1.52.3 dependency window, zero first-party windows. Of 1,681
object bytes 1,370 equal the target raw. All 1,364 outside the recorded
fields and psABI rewrites agree. The 74 four-byte fields are 16 PC32,
12 PLT32, 35 GOTPCREL, 7 GOTTPOFF and 4 TPOFF32. The seven initial-exec
to local-exec rewrites also cover three opcode bytes each, checked by
tools/byte_progress.py. The context displacement is −0x1130 at all seven
sites. The two panic cleanup pairs use −0x460 and −0x458. These are
observed TLS bindings, with no reconstructed global TLS layout.
[census.json](census.json) retains the masks, differences, target
destinations, GOT resolutions, branch table and exception bytes.
[bodies.bin](bodies.bin) is the unlinked compiler body. Only Rust symbol
disambiguators and anonymous label hashes are normalized in the report.

FDE length, range, augmentation size and CFI match excluding [4,12)
and [17,21) for the CIE, initial PC and LSDA references. Both raw FDEs
are in [offline.log](offline.log). All 196 exception bytes at 0x263fbc
match. Controls change all 1,364 unmasked positions individually, shift
the function, table and LSDA, truncate the body and corrupt the point
and TLS opcodes. No raw identity, exact Tokio version, CIE closure,
whole-table placement, transitive helper, source path, fixture execution
or gate claim. Next isolate the distinct range poll at 0x2b230d0.

## Reproduce

Linux x86-64, Python 3.12, pyelftools 0.33 and rustc 1.95.0 (59807616e).
ThinLTO, overflow checks, opt-level 3, two final crate codegen units.
Empty native archives and unresolved symbols allow inspection of Rust
objects only. Cargo warns about the inactive archive-index feature on the
imported module. No output binary or captured program is executed.

```sh
d=research/work-items/RE-009-i3910-point-task
p=research/work-items/RE-009-node115-archive-joins
cargo +1.95.0 fetch --locked --target x86_64-unknown-linux-gnu --manifest-path "$p/Cargo.toml"
for i in a b; do
  bash "$d/build.sh" "$i"
  nm -SC "work/point-task-$i/target/release/block-join" | grep 'BlockReader::point$'
  python3 -B "$d/census.py" "work/point-task-$i/target/release/deps"
done
(cd "$d" && sha256sum -c MANIFEST.sha256)
```

To regenerate, add --write on a and --register on b followed by
`make catalogue`. Registration uses register_census_delta and moves
only this row to fp-storage.
