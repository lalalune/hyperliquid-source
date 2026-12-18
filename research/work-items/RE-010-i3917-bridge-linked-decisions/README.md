# RE-010 #3917 · Do the three Bridge2 decision wrappers link to the tracker model?

Linux x86-64 hl-node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Bridge callers, l1-shared tracker specializations and their cleanup paths.
All addresses are ELF VAs. Source base 6fbce5931b. Static comparison only.

## Result

The [deposit probe](../RE-011-i3917-bridge-deposit-decision/) returned a
supplied decision. The [finalization probe](../RE-011-node115-bridge-identity-batch-18/)
stopped at external recording calls. Here the three complete wrappers call
actual [tracker specializations](trackers.rs) in one linked image. Their
result is an optional triple of two maps and the value. [The wrappers](wrappers.rs)
use the original key and the returned value and drop both maps. Epoch and
withdrawal use [vote](../../../src/bridge/src/vote_decision.rs) directly.
The deposit specialization has a second voter population.

| State call sites | Wrapper range | Tracker | Raw equal | Equal outside RELA |
| --- | --- | --- | ---: | ---: |
| 0x44d65d7, 0x44d660b | 0x3f0e670..0x3f0e91a | 0x368d380 | 652/682 | 650/650 |
| 0x44d80c1 | 0x3f0e920..0x3f0eb08 | 0x368b9d0 | 463/488 | 460/460 |
| 0x44d7df5 | 0x3f0eb10..0x3f0ed7a | 0x368c5b0 | 593/618 | 590/590 |

Each wrapper calls at +0x32. The epoch path now connects a matched
wrapper to a matched 3035-byte tracker. On the other two paths only
the wrapper and selected callees match. Their trackers remain 3823/3933
and 3528/3529 bytes respectively (probe/target). The four incoming
sites are checked in the target only.

## Cleanup edges

The two sites in each tracker call the same result destructor. The last
column identifies the second-map release on unwind. These names describe
the compiled model. In particular the uninhabited second signer is an
inference from the generated code.

| Tracker | Two call sites | Result drop | Bytes | Second map |
| --- | --- | --- | ---: | --- |
| 0x368acd0 | 0x368b7ea, 0x368b9b1 | 0x36d5270 | 362 | 0x36cf740 |
| 0x368e2e0 | 0x368ecd8, 0x368ee99 | 0x36d3780 | 362 | 0x36cf740 |
| 0x368b9d0 | 0x368c3be, 0x368c598 | 0x36d18e0 | 330 | 0x36e1920 |
| 0x368c5b0 | 0x368d19a, 0x368d366 | 0x36d3a40 | 330 | 0x36e1920 |
| 0x368d380 | 0x368e0e9, 0x368e2ca | 0x36d69c0 | 362 | 0x36ce010 |

The wrapper unwind edges reach 0x3f1c650 for deposit and 0x3f46120 for
both finalizations. Their 171 and 139 bytes repeat the respective layouts
and bindings of 0x36ce010 and 0x36e1920. The signature result drops are
twins, as are the two 330-byte drops. Each pair has separate compiler
symbols and target FDEs. Grouping by equal bytes outside RELA, field
offsets and ordered target destinations leaves **nine distinct layouts**
among these 13 functions. Their representatives have 3148/3323 raw and
3135/3135 outside 47 fields. All are already measured in the registry.
No new coverage or gate change.

The [comparison](linked.json) includes these 13 physical FDEs plus the
[eight earlier comparisons](../RE-010-i3917-bridge-finalized-flow/integrated.py)
rebuilt with the triple return type. The earlier verifier runs with
three updated expected Rust drop symbols derived from the specializations.
There are 21 relocation-qualified bodies, zero raw-equal, 16190/16964 raw
bytes and 16132/16132 outside 208 four-byte linked .rela.text fields.
These totals describe the physical [linked output](linked.bin) only.
Two unmatched tracker extents are excluded. Each reference is checked
in both images. All 40-byte wrapper and 36-byte result exception tables
agree. The five map drops have no LSDA. Frame checks validate the CIE
distance and PC at FDE +4 and +8, and for zPLR the LSDA and indirect
personality links at FDE +17 and CIE +19 before excluding these four-byte
fields. No instruction edits or placement.

## Reproduce

Linux x86-64, rustc 1.95.0 (59807616e), Python 3.12.3, pyelftools 0.33,
Capstone 5.0.7. Run from repository root with the cached locked dependencies
of the [error model](../RE-005-node115-error-drop-glue/candidate/).
The verifier creates two clean directories in work/, compiles the base
rlib with bitcode and uses the locked overflow-checked ThinLTO release
profile and --emit-relocs. Pass --write to regenerate the two comparison
files. Only independently authored tests run.

```sh
p=research/work-items/RE-010-i3917-bridge-linked-decisions
python3 -B "$p/linked.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
cargo +1.95.0 test --locked --offline -j1 --manifest-path src/bridge/Cargo.toml --target-dir work/tests17 --test vote_decision --test finalize_vote
python3 -B -m pytest -q tests/test_bridge_signature_trackers_115.py tests/test_bridge_deposit_votes_115.py tests/test_action_wire_error_drop_glue_115.py tests/test_action_wire_error_drop_copies_115.py
make verify catalogue-check
```

[Offline output](offline.log) retains both build results and per-body
counts. Every single-byte change, omitted field and truncated body fails.
For the 13 wrapper and cleanup functions the checker also rejects each
redirected binding and mutations of frames, CIEs and available LSDAs.
The Rust tests include absent decisions, release order, and different
submitted and recorded values. They exercise the source model only.

## Remaining gaps

The final u64 forwarded by the finalization wrappers is unused by the
two tracker specializations. Its original type and meaning are unknown.
The model retains the earlier stand-ins for quorum and error payloads.
The five tree drains are checked as call destinations. The validator,
empty and signature drains at 0x3911120, 0x3909ff0 and 0x3909890 build to
958, 850 and 958 bytes against 938, 834 and 938. Equal lengths at
0x39094e0 and 0x39114d0 still leave instruction differences. Allocator,
personality, vtables, data placement, the full denominator and integrated
node identity remain open. Next isolate the tree drain code generation
shared by the validator drop and the insertion at 0x3cdf6b0.
