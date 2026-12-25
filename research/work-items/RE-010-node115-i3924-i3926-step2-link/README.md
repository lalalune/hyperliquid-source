# RE-010 #3924 and RE-008 #3926 · Placement with three bodies withheld

Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
MIT. Source reviews at `724f3d16415d4a506ae8443035b59711a1751aa5`.
The upstream packets retain the original source base and negative builds.

Can other code and data select the destinations of all 36 compiler fields
without reading any of the three functions' target operands? Yes, conditional
on the indicated function bases, type and helper-role assignments.

| #115 entry | Role | Unplaced equal | Outside fields | Fields | After placement |
|---|---|---:|---:|---:|---:|
| 0x4ddd750 | action-dispatch, L1Map removal | 793/823 | 787/787 | 9 | 823/823 |
| 0x51d7a30 | rust-alloc, BTreeMap removal | 461/501 | 461/461 | 10 | 501/501 |
| 0x5a8cdb0 | rust-alloc, settings Arc release | 337/395 | 327/327 | 17 | 395/395 |

## Reproduce

From the repository root with Python 3.14.10 and Capstone 5.0.7.

```sh
set -eu
p=research/work-items/RE-010-node115-i3924-i3926-step2-link
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/verify.py"
```

The [display](../RE-010-node115-i3924-step2-a/) and
[settings](../RE-008-node115-i3926-step2-a/) packets provide the original
compiler runs, source, fixtures, caller chains and FDE checks. Follow their
replay instructions first to regenerate the Rust evidence. The first-party
L1Map specialization is reached from both display-name cores, and reproduces
the [previous hybrid removal](../RE-010-node115-i3924-pair-a/) with the
same source bytes. The new comparison uses the build containing both removal
routines. The 331-byte tree control and the 1,175-byte hybrid control remain
in the display packet. The allocator drop uses the original opaque callbacks.

## Evidence

**Change types** — non-UI. The [placement script](verify.py) reads only
local files. It uses the three compiler sections and their RELA records,
omitting all observed displacements, endpoint assignments and target bytes.
The comparison bases are assumed. The decoded FDE starts and ranges must
agree. The script clears all three text ranges before resolving any binding.
It also repeats resolution after replacing all three inputs with 0xcc bytes.

**Proof of change** — [records](records.json) give all choices, peers and
fields. The [witness list](witnesses.json) pins the SHA-256, size and offset
of each helper excerpt and preserves the origin of any field exclusions.
It uses no live registry values. Nine placed excerpts are compared in full.
Five other helper searches exclude only their listed four-byte operands.
The linked observer witness includes nonzero operands. No exclusions apply
to the three final placed comparisons.

* Eleven roles have one matching complete FDE each, outside the three
  withheld ranges. In particular, the display parent uses the same-build
  tree symbol at its comparison base. Its search, collection, iterator and
  wrap-copy helpers use separate prior compilations. This tests caller
  placement only. The five-unit collector and iterator themselves still
  differ from the target.
* The logger, writer and observer witnesses match 6, 11 and 2 bodies.
  Within 64 KiB on either side of the Arc entry, six other FDEs directly
  call all three roles. Each selects the same triple. The selected logger
  also jumps to the selected writer. Its Rust release symbol separates the
  writer specialization from the observer specialization.
* The tree's two Rust Locations and the height assertion occur multiple
  times. Candidates come from the compiler's literal, file path, line and
  column, with file pointers resolved through RELATIVE entries. In the same
  64 KiB radius around the tree, 43 other FDEs contain RIP-relative LEAs
  referencing all three. Every such triple agrees.
* Local GOT slots are selected by unique RELATIVE addends. Dynamic symbols
  identify memcmp and the unwind resume slot. Its PLT stub must jump to
  that slot. Each four-byte compiler field is zero before applying
  signed destination minus four minus field VA. The [output](placed.bin)
  is built before the byte comparison, with no masking.

**Test results and runtime logs** — [offline replay](validation.log).
All 36 single-field destination shifts failed. Replacing the withheld
inputs left the computed bytes and all decisions unchanged. The
[three candidates](placed-candidates.json) preserve unplaced comparisons
under `prior_candidate`, including the [hybrid compiler section](hybrid.hex).
Only one comparison per interval counts. The two separate unequal-length
packets receive no aligned credit here.

The placements rely on inferred roles, the selected neighboring region and
the observed link layout. They do not establish nominal types, transitive
helper identity, native unwind semantics or whole-node equivalence. The
captured executable was treated as data. No gate change is requested.
