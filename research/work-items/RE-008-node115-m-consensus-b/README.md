# RE-008 #3926 · Block Debug data on Linux x86-64 node #115

Can a derived Rust Block formatter independently reproduce the Time trait
object table and the three adjacent label objects referenced by the node?

Base fb70a31a1abb64d7b659372828a5ff54f225d06f. ELF artifacts/node/115/hl-node
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
The local RE-008-i3926-rpc-store-constructor README links
[lalalune #3926](https://github.com/lalalune/hyperliquid-source/issues/3926).
The consensus gate count is 3/4. The root data registry and its JSON
shards have no interval intersecting either range below on this base.
The technical gap is valid. Live issue state was unavailable offline.

## Evidence

RE-008-node115-consensus-time-debug already identified the table and
matched its method. RE-008-node115-consensus-staking-logic-byte-matches
provided the field order and layout constraints. This adds whole compiler
input sections, linked PIE checks, pointer controls and candidate records
for four data objects. No additional code coverage is claimed.

* At 0x5941bb0 the 168-byte Block formatter references 0x93851c..0x938530
  (exclusive end) as three separate slices. The 5, 9 and 6 byte lengths
  of Block, tx_hashes and parent agree with three distinct rustc sections.
  PC32 references occur in instruction order parent, Block, tx_hashes.
* Its LEA at 0x5941bee selects 0x64b6b40..0x64b6b60. The rebuilt
  32-byte section has one R_X86_64_64 at +24 to the Time method.
  The linked Rust and target tables both contain words 0,12,4,0 on
  disk. Each has a RELATIVE relocation at +24. The node addend is
  0x5960990. The raw zeros alone cannot establish that binding.
* The method spans 392 bytes by compiler extent and target FDE.
  358 bytes agree directly. Re-evaluating only the ten compiler PC32
  or GOTPCREL displacements at paired RIP operands yields 392/392.
  The log records both destinations. Literal bytes, chrono GOT slots
  and the already registered 48-byte PadAdapter table with three method
  slots are checked. Downstream methods use linked symbols, known target
  addresses and FDE lengths, without recursive body comparisons.
* Both neighbors, their method addends substituted into the correct
  header, an interior pointer, wrong kind, zero addend and shifted
  label starts fail. See offline.log. objects.bin contains only the four
  rustc sections in records.json order. candidates.json is for review.

The layout suggests a Time newtype over NaiveDateTime. Other fields
are layout witnesses. The rebuilt Block caller is 171 bytes, so references
are paired by ordered RIP operands within the two bodies. No caller
identity, other field type identity, original symbol boundaries in merged
rodata, full consensus behavior or gate completion is inferred.

## Offline replay

From repository root on Linux x86-64 with rustc +1.95.0 (59807616e),
Python 3.12.3, Capstone 5.0.7 and pyelftools 0.32. GNU binutils 2.42
was used for inspection. build.sh gives the exact rustc invocations for
vendored num-traits 0.2.19, chrono 0.4.38 and the MIT probe. Upstream
sources remain under their original licenses. No captured code runs.

```sh
p=research/work-items/RE-008-node115-m-consensus-b
python3 "$p/replay.py" && (cd "$p" && sha256sum -c MANIFEST.sha256)
```

Initial recording used python3 "$p/replay.py" --record. Replay rebuilds
under work/ and checks all four outputs without updating them.
make doctor ran on bf0aa9064. make verify reported the existing
tools/elf_index.py mismatch there and passed after main advanced to
fb70a31a1 before staging. No shared files were changed here.
