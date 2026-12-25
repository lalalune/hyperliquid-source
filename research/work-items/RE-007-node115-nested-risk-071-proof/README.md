# RE-007 #3916 · Predict the cached fold and at_cap operands on #115

Worker nested-risk-071, risk. Tested base 35e1f98ed210f6f29a098700b47c42a10d8479a0.
Linux x86-64 artifacts/node/115/hl-node SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Only this packet changes. replay.sh builds the existing registered Rust,
verify.py predicts fields and runs corruption tests, offline.log records
hex, ELF relocations, helper evidence and results. MANIFEST.sha256 covers these files.

## Boundary and observations

src/node115-risk-asset-ntl-fold/bin/Cargo.toml builds recon. Its main
calls asset_ntl_fold::anchor, which uses black_box and synthetic inputs.
No production identity is assigned to main, anchor or margin_a/b.
The original 675-byte attempt remains unequal. The catalogue uses the
subsequent [notionals harness](../RE-007-node115-asset-notional-folds/)
for the same cached total and the at_cap caller. That packet checked
destinations supplied in a table. This replay derives them outside both
measured functions and compares the rebuilt unplaced sections to its
source.hex. The new rest_limits adapter concerns the pretrade path.

| Existing candidate | Raw | ELF fields | Predicted comparison |
|---|---:|---:|---:|
| node115-risk-asset-ntl-fold-37c1480 | 589/616 | 7 | 616/616 |
| node115-risk-asset-notional-44883f0 | 1000/1071 | 19 | 1071/1071 |

* The mapped fold at 0x37c0fd0 has eight relocations. Matching the exact
  object symbols across monomorphizations gives seven cached references.
  Both mapped searches converge on 0x45547e0. The two checked arithmetic
  paths share pdi.rs line 32 and use distinct panic slots.
* The pretrade FDE at 0x44868f0 identifies both entries independently.
  Its call at 0x4486970 goes through RELATIVE slot 0x64e5a78. Its direct
  call at 0x4487492 selects the cached fold. The cap object's PLT32 at
  +0x37a names that precise fold section. Two other PLT32s name the
  search symbol. The pretrade floating comparisons supply the clamp
  constants, and the oracle clamp minsd at 0x38baa33 selects the 0.9
  copy. The cap object's two sequences use these same literal bytes.
* Pretrade's unwrap sequence and bounds path supply the message, vtable,
  quantity and oracle records and panic slots. The oracle records at
  0x646e3e0 and 0x648ba20 both resolve to oracle.rs line 433 column 18.
  A single rebuilt location symbol therefore needs separate placements
  in these two target contexts. The vtable prefix agrees for 24 bytes.
  The fourth target word resolves to an FDE, with no method identity claim.

## Method and limits

Names and reuse of peer placements are inferences tested against the two
held-out bodies. For PC32, PLT32 and GOTPCREL use destination + explicit
addend - field VA, taking the slot address for GOTPCREL. No masking,
rewriting or target execution. All ordinary bytes compare directly.
98 differing bytes in 104 field bytes are explained. These are two
existing rows for coordinator review, zero new memberships. No linked
artifact, shared registry, gate, helper equivalence or whole-node claim.
The notionals search emitted 291 bytes versus the 289-byte target.
Only its destination is claimed here. FDE decoding checks direct branch
boundaries, without asserting reachability or unwind program equivalence.

## Reproduce from repository root

Use Python 3, Capstone 5.0.7, pyelftools 0.32 and Rust 1.95.0. The build
uses two jobs, locked offline inputs and work/r071 for saved objects.

```sh
p=research/work-items/RE-007-node115-nested-risk-071-proof
bash "$p/replay.sh" >work/replay071.log
cmp "$p/offline.log" work/replay071.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

All 26 one-byte displacement corruptions and two opcode corruptions
must fail after digest validation. Four wrong placements test both
oracle swaps, the duplicate 0.9 and the wrong fold. The first build
timed out and succeeded on retry. make doctor and make verify passed
during initial inspection. After main advanced, make doctor passed and
make verify passed imports then timed out at verify_packets.py after
180 seconds. Packet checks are independent of that repository-wide run.
