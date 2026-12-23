# RE-008 #3926 · Which quorum rule do QC and timeout validation share?

Consensus, Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference tree 7654decf3e. Static comparison of one complete function.
All addresses are ELF virtual addresses. No captured or probe executable ran.

## Observations

The RELATIVE record at 0x64e8780 names 0x595bc40. FDE 0x1390d68 covers
[0x595bc40,0x595c268). The verifier checks three separate caller FDEs,
their call instructions and zero-result branches in [offline.log](offline.log).

| Caller | Call | False path |
| --- | --- | --- |
| 0x2e112f0 | 0x2e118bc | Keeps AL in R12B through a separate threshold check and branches at 0x2e118f5 to 0x2e11a2c |
| 0x595f880 | 0x595f903 | 0x595f9dd stores 7 |
| 0x5960390 | 0x5960714 | 0x596079c stores 8 |

The last two callers have existing [QC](../RE-008-node115-consensus-identity-batch-13/)
and [timeout](../RE-008-node115-consensus-identity-batch-24/) comparisons.
The [inventory](../RE-008-node115-consensus-owned-inventory/candidates.tsv)
marked the callee as a library instance. All three panic Locations indeed
come from Rust's B-tree navigation or checked accumulation. The complete
function also owns the following logic outside those generic operations.

* At +0x1d a call through 0x64e6a98 reaches 0x4d3e1a0. A false result
  exits before the double at config+0x88 is loaded.
* +0x27 through +0x93 distinguish nonfinite inputs by the magnitude
  bits. Nonfinite inputs substitute 1.0. Finite inputs clamp to [0,0.7].
  Zero after clamping returns true without counting.
* Otherwise the loop visits a set of 20-byte keys. It compares each
  key via memcmp with entries of the second argument's set at +0x20.
  +0x3b0 through +0x402 convert the hit count and the length at +0x30
  to doubles, multiply the length by the fraction and use SETA.
  Exact equality fails.

## Interpretation and comparison

[node.rs](node.rs) implements this as a consensus policy over validator
membership. The caller evidence, stake prerequisite and config-dependent
decision support first-party ownership of the enclosing function.
No separate credit for the inlined standard library code, callers or
helper. [weights.rs](weights.rs) implements the prerequisite in a separate
crate using the earlier [stake and fraction evidence](../RE-008-quorum-count-fraction-115/).
Field names, separate map and membership types, and the config prefix
remain layout hypotheses. The ring model assumes unique keys.

The raw 1,576-byte STT_FUNC in [bodies.bin](bodies.bin) agrees at 1,536
positions. [census.json](census.json) lists every field. Seven PC32
and five GOTPCREL fields have width four and addend −4. All 1,528 other
bytes agree in both the object and inspection link. Placing the twelve
fields at the observed destinations reproduces the full target body.
The verifier checks all four constants, both memcmp GLOB_DAT records,
three complete source Locations and the GOT call roles. The object
and link also match the target CIE, CFA program, personality and LSDA
including the three call-site records. Absolute linker placement and
CIE pointers are outside this comparison.

Three codegen units reproduce the function. Two and four give 1,542
bytes each. Changing the cap to 0.6 gives identical unlinked code but
fails the constant comparison at +0x78. An inclusive threshold changes
only +0x401 from 0x97 to 0x93. One flipped bit at each byte is detected
by code or destination checks. Both one-byte extent changes are rejected.

## Two certificate callers sharing the policy crate

[joint.sh](joint.sh) reuses the MIT batch-24 model and replaces its
quorum stand-in. The stakes provider now returns a reference to the
full Stakes layout. Signer filtering and the per-entry check receive
its map at offset zero. The quorum function sees both the map and
the set. A double occupies part of the validator padding at +0x88.

In [joint.log](joint.log) the policy's raw object bytes equal the
standalone build. The timeout check [0x5960390,0x59608a8) has 1,256
raw matches and 1,252/1,252 equal outside thirteen four-byte PLT32
or GOTPCREL fields with addend −4. Its +0x386 operand points to a
GOT entry for this exact quorum symbol. Both complete functions agree
after placement. Both joint frames have four extra trailing CFA nops
and otherwise equal unwind fields. The timeout comparison adds no
registry row. This inspection link permits unresolved allocator imports.
The QC, parallel signature and stake-provider stand-ins in the timeout
model are still boundaries.

A second link uses the same weights, rules and policy rlibs with the MIT
batch-13 QC model. The QC function [0x595f880,0x595fd17) has 1,140 raw
matches and 1,135/1,135 outside ten PLT32 or GOTPCREL fields with addend
−4. Its object and linked frames agree exactly with the target. The
policy object matches the first link and retains four trailing CFA nops.
The QC link uses GLOB_DAT at the +0x85 operand's slot for the defined
1,576-byte quorum export. The target uses RELATIVE. The verifier checks
both forms and the error-7 destination. This does not address dynamic
symbol interposition. The stake lookup, signer collection and signature
verification imports are unresolved in the QC probe. No new coverage
for either caller or for the second copy of the policy. These are
separate static comparisons. No signature operation was performed.

## Reproduce

Run from the repository root on Linux x86-64 with rustc 1.95.0
(59807616e, LLVM 22.1.2), Python 3.12.3, Capstone 5.0.7 and pyelftools
0.33. The standalone crates use only std. The probe uses opt-level 3, checked
overflow and local ThinLTO. The two caller links use ThinLTO with
three policy units, sixteen timeout units and one QC unit. No original build flags are inferred.

```sh
set -eu
p=research/work-items/RE-008-i3926-quorum-count-595bc40
(cd "$p" && sha256sum -c MANIFEST.sha256)
for d in work/qcount-a work/qcount-b; do
    bash "$p/build.sh" "$d"
    python3 -B "$p/census.py" "$d" >"$d/result.log"
    cmp "$p/offline.log" "$d/result.log"
done
cmp work/qcount-a/u3/node work/qcount-b/u3/node
for d in work/qjoint-a work/qjoint-b; do
    bash "$p/joint.sh" "$d"
    python3 -B "$p/census.py" "$d" --joint >"$d/result.log"
    cmp "$p/joint.log" "$d/result.log"
done
cmp work/qjoint-a/out/node work/qjoint-b/out/node
cmp work/qjoint-a/out/libconsensus_types.so work/qjoint-b/out/libconsensus_types.so
objdump -d -Mintel --start-address=0x595bc40 --stop-address=0x595c268 artifacts/node/115/hl-node
python3 -B tools/byte_window_overlaps.py
make verify catalogue-check
```

Initial capture used `--record`, followed by `--register` on the same
build and `make catalogue`. The verifier uses the existing shard writer.

## Remaining gaps

The linked stake helper spans 2,084 bytes versus 365 in the target.
The target calls separate folds at 0x4e44c00 and 0x4e406f0. The model
does not recover that split. The config producer, panic and memcmp
implementations, whole-program data layout and joint TC to QC integration
remain open. No vtable calls occur in this window. No change to any
gate. Next connect the timeout check to the QC validator via 0x595fd20
and check its high-certificate error propagation.
