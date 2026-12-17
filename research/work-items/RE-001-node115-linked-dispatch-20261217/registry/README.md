# RE-001 · Which placements extend #115 coverage?

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Compare with registry revision `bd75a0ffd4b172f028afa2cc44395c2ab870f914`.
All addresses in [windows.tsv](windows.tsv) are half-open ELF VA ranges.
The excerpt column names the compiler output. The offset is measured in
bytes after hex decoding when applicable. The evidence column points to
the originating packet for object builds, negative findings, chosen
bindings and replay commands.

## Evidence

Change types: non-ui

Proof of change: All 23 complete bodies in [the replay](offline.log)
match without masks at their specified addresses. Of 11,889 placed bytes,
7,670 are first-party, 2,344 are rust-alloc, 696 are rust-core and
1,179 are rust-std. First-party credit follows the existing attributions
and the wrapper evidence in [the parent](../README.md).

| Effect | Bodies | Compared bytes added | Raw-equal bytes added |
| --- | ---: | ---: | ---: |
| Referral wrappers | 4 | 708 | 708 |
| Shared filtered vector collectors | 2 | 738 | 738 |
| Prior comparisons with placed operands | 17 | 0 | 932 |
| Total | 23 | 1,446 | 2,378 |

Prior sources, displacements, evidence and any older candidates remain
under `prior_candidate`. The placement selection covers central and
multisig dispatch, EVM routing, two RPC writers, the TCP connector and
cleanup bodies, peer queue operations and hard-link path adapters.
The code totals exclude jump tables, associated data and helper code
outside the listed functions. This is conditional on the measured ELF
layout. No module or delivery gate changes.

## Reproduce

From this registration revision, with Python 3.12.14 and the authenticated
file, run the following offline checks. The first verifier also checks
the underlying seven placements. The second checks the comparison
registry, target and source digests, FDE extents, historical differences
and non-overlap. The repository catalogue independently checks the full
registry. The target never executes.

```sh
set -eu
p=research/work-items/RE-001-node115-linked-dispatch-20261217
python3 -B "$p/compare.py" | cmp - "$p/offline.log"
python3 -B "$p/registry/verify.py" | cmp - "$p/registry/offline.log"
(cd "$p/registry" && shasum -a 256 -c MANIFEST.sha256)
make verify catalogue-check
```

Test results: All 11,889 individual one-bit changes fail comparison.
The next question is whether the callers and helper data can be
predicted independently of the layout used for these placements.
