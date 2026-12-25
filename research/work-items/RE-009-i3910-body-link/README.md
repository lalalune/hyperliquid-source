# RE-009 #3910 · One archive reader link through the block cleanup

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
ELF virtual addresses throughout. The captured node and all generated
readers were read statically.

Both calls from the pair cleanup now reach a matching 446-byte
`BlockBody<EthereumTxEnvelope<TxEip4844>>` destructor in the same
executable as the [41/41 scan](../RE-009-i3910-spec35/). Its two calls
to the envelope destructor still disagree. This result changes the
reference evidence for existing dependency windows. The scanner remains
the only first-party function here and no scope gate changes.

| Complete link | Scan at 0x2698000 | Projection at 0x231bc30 | Pair at 0x26b51d0 | BlockBody at 0x26ac2d0 |
|---|---:|---:|---:|---:|
| plain | 41/41 | 12/12 | 22/24 | 429 bytes |
| early | 40/41 | 12/12 | 24/24 | 446 bytes, 11/13 |
| joint | **41/41** | **12/12** | **24/24** | **446 bytes, 11/13** |
| keepref | 41/41 | 12/12 | 22/24 | 429 bytes |

[records.json](records.json) contains the four joint rows. They remain
together for replay. Only the 1,484-byte scanner is a Storage caller
for the first-party count. [links.json](links.json) preserves every
profile, including the rejected helper bytes and every ThinLTO cache
object hash. All profiles use the same pinned archive graph with the
same four current DB and base source postimages.

## Which calls reach which objects

The joint executable SHA-256 is
`293a586d31d88b409830a6f107056f95e4a620d19973750b02eb2ca8602f46bb`.
The displacements below are relative to the first byte of each caller.

* At 0xaa1490 the scan's +0x4c5 reaches the 514-byte projection at
  0xb212c0. The +0x4f9 operand reaches the 696-byte pair at 0xb1ac80.
* From that pair, +0x2b and +0x233 reach 0xb1a990. Both object
  relocations reference the same local section. The link map assigns
  that section and the pair to archive codegen unit 22. Only one of 194
  cached ELF objects contains all 24 live text sections of that member.
* The block cleanup's +0x31 and +0x161 both reach 0xaa3b20. The
  generated helper spans 1,008 bytes, while the #115 destination
  0x23001a0 spans 330. The [prior key3 control](../RE-009-i3910-pair-cleanup/)
  measured 1,056 bytes there. These two fields remain rejected even
  though their destination addresses have independent placement evidence.

[capture_lld.py](capture_lld.py) reads one LLD map and its private
initially empty cache at a time. It follows the actual calls from the
scanner, checks object section identities and verifies that every
reached body agrees with its own unlinked digest after clearing its
RELA fields. The reference classifier's target-displacement overlay
is discarded. [verify_lld.py](verify_lld.py) invokes the previous
reference and frame checks without modifying them. It also compares
each signed displacement from the PIE, requires matching object
symbols, and rejects a helper from another executable.

All 2,780 bytes outside the 90 four-byte fields agree. Of 3,140 text
bytes, 2,798 in the original objects and 2,816 in the linked reader
agree before placement. The previous scanner, [row](../RE-009-i3910-row-link/)
and [value cleanup](../RE-009-i3910-value-drops/) predictions reproduce
all four windows including the 13 block operands. These are reused
placements. No new operand is inferred from the checked caller's
bytes. Placement, direct reference comparison and whole-program
equivalence are separate questions.

The original CIE, CFA programs, personality, LSDAs and 15, 7, 14
and 6 call sites respectively agree for the scan, projection, pair and
block. These checks include the terminal no-op instructions in the
frame records. The [offline replay](offline.log) rejects 207 changes,
including one bit in every linked operand and prior prediction,
opcodes, addends, unwind data, a mixed executable, a falsely accepted
transaction and the earlier scanner regression.

## What changes in LLVM

The Rust source is unchanged from the 251 reader harness. All profiles
use the same [DCE preparation](../RE-009-i3910-spec35/prelink.sh),
32 archive codegen units, library optimization level 3 and application
level 2. Cargo's dependencies supply linker-plugin bitcode. The
application uses `-Clto=off -Clinker-plugin-lto` so bundled rust-lld
22.1.2 runs the final ThinLTO pipeline. The wrapper records both rustc
commands. The link disables x86 relocation relaxation in the backend
and linker to retain ordinary GOTPCREL records, with merging and
aliases enabled. Every flag is global to its compilation step.
There are no hand-edited objects, bitcode or ELF operands.

The plain pipeline uses `thinlto<O2>`. Joint uses

```text
require<profile-summary>,cgscc(inline,function(simplifycfg)),cgscc(argpromotion),thinlto<O2>
```

The global inliner settings give a memory access cost of 5, call
penalty of 20 and cold call-site threshold of 46. [remarks.log](remarks.log)
summarizes the actual LLD inliner decisions. The [logs](logs/) include
full compressed YAML files for the selected modules, their input
inventories, complete compiler diagnostics, commands and map excerpts.
[build.log](build.log) and [keepref.log](keepref.log) retain the full map
digests. These settings are a reproducible experiment. The #115 build
flags remain unknown.

1. The first pass declines to inline the prefix clone at 230 against
   225. It gets inlined at 85 against 225 later, preserving both prefix
   helper signatures in the caller. The queue destructor likewise
   changes from 230 to 215 against 225.
2. The optional withdrawals destructor on unwind first costs 70
   against 46. With argument promotion it later costs 20 and inlines.
   Omitting only `cgscc(argpromotion)` in keepref gives 55 and the
   429-byte block cleanup. The joint 446-byte object has the signed
   nonpositive-capacity check at +0x191 on unwind. The normal path
   still tests the absent-value niche and zero separately.
3. Omitting only `require<profile-summary>` in early admits the
   cold `finish_grow` at 195 against 225. The resulting
   `RawVec::grow_one` occupies 148 bytes at scan +0x3ca instead of
   100. Joint rejects that inline at 60 against 45, restoring the
   final reference. These are the optimizer's reported decision
   costs, which can stop early on a rejected call.

## Reproduction

Run from the repository root with the #115 artifact and the offline
Rust 1.95.0, Python, NumPy and Capstone dependencies listed in the build
log. The saved evidence replay does not compile or execute a reader.

```sh
p=research/work-items/RE-009-i3910-body-link
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/verify_lld.py"
python3 -B "$p/repeat.py"
```

For a fresh four-profile build choose a new output directory.

```sh
out=work/body-link-rebuild
bash "$p/build.sh" "$out"
python3 -B "$p/capture_lld.py" "$out"
python3 -B "$p/logs_lld.py" "$out"
python3 -B "$p/verify_lld.py" "$out/evidence"
cmp "$p/records.json" "$out/evidence/records.json"
```

The captured builds reused an existing offline native RocksDB and
Snappy library directory and private Cargo dependency cache via
`NATIVE_DIR` and `RELEASE_CACHE`. The script builds these when absent.
The first three profiles were run together. The keepref ablation ran
in a later staging from the same pins. [repeat/](repeat/) records an
earlier joint link without optimization logging. [repeat.log](repeat.log)
checks identical executable and object hashes, references and unwind
records. The Cargo filename suffix in the map member names changes
with the command. Paths and unrelated binary content can vary on
another toolchain installation. The comparator always checks the
actual linked sections and #115 reference fields.

