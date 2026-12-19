# RE-010 #3924 · Sub-account spot transfer, arm 33

Component action-dispatch, reference 9a8b13e0d1. Linux x86-64 node #115,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Can the central, recording and timed ownership and length checks all be
reproduced through the call to spot send? Static analysis only. Addresses
are ELF VAs, ends exclusive.

## Evidence

| Path | Caller instructions | Processor FDE | Map offset | Send | Raw equal |
|---|---|---|---|---|---|
| Central | 0x285e687, 0x2c18b99 | 0x2c032c0..0x2c03528 | 0x3ca0 | 0x2c00460 | 597/616 |
| Recording | 0x534ae8e | 0x54f3230..0x54f3498 | 0x4810 | 0x54eca90 | 598/616 |
| Timed | 0x534b08e | 0x54f34a0..0x54f3708 | 0x3ca0 | 0x54ec710 | 598/616 |

The [scope](../RE-010-node115-action-dispatch-scope/scope.tsv),
[handler packet](../RE-010-node115-signer-and-transfer-handlers/README.md)
and [spot transfer anchors](../RE-010-i11358-sub-account-spot-transfer/README.md)
supply the role and action leads. [census.json](census.json) contains the
full target hex, decoded caller witnesses, FDE addresses, CIE and CFA,
hashes and all difference offsets. Each processor decodes to 148 instructions.

At +0x21 the flag at action +68 controls two CMOVs. Nonzero selects
signer then sub-account (action +48), zero reverses them. The table
length at map +16 selects empty, singleton or hashed lookup. The latter
bounds-checks the returned index and uses a 48-byte stride with value
at +28. A miss or unequal 20-byte owner writes the ordered pair at output
+2 and 0xe9 at +0. This precedes both length comparisons at +0x1ff and
+0x210. Each accepts lengths below 101. Both failures set 0x158, but only
the first stores the action pointer at output +8. Success passes the
ordered pair by reference, token pointer and length, action +24 and a
zero stack argument to the send call at +0x23a.

## Implementation and comparison

[transfer.rs](transfer.rs) reuses the MIT signer packet's 20-byte SipHash
and equality projections. The ordering, ownership handoff and submit
boundary are reconstructed here. A first tuple-based build had 618 bytes,
including reordered copies near +53 and on both ownership outcomes.
Writing the pair fieldwise before returning ownership status, with the
temporary sender borrowed and the receiver passed by value, gives 616.
Both fields are initialized on both returns. The scratch word, optional
mode, error layout, lifetime choices and compiler hints are models.
No original source structure or build flags are inferred from the match.

[bodies.bin](bodies.bin) stores two distinct unplaced Rust bodies once
each. Central and timed share offset zero. Three disjoint target windows
give 1,793/1,848 raw equal bytes, zero raw-equal functions and three
relocation-qualified functions. All 1,788 bytes outside 15 four-byte
fields agree. No branch or stack operand is masked. The compiler's RELA
entries have addend -4. The verifier checks the following displacements
from each target and the corresponding compiler symbols and field types.

* PLT32 at +220, +236 and +571 reach hash 0x4717440, index lookup
  0x3ed25b0 and the respective send above.
* PC32 at +600 reaches Location 0x6493b30. A relative relocation
  points at 0x449ca9. The 57-byte path and line 762 column 26 match
  the compiler Location after mapping the IndexMap crate root to the
  target's vendor prefix. The source has an R_X86_64_64 file reference.
  IndexMap 2.5.0 instead produced line 697. The path prefix is supplied,
  and the matching 2.10.0 line is insufficient to identify a private fork.
* GOTPCREL at +612 reaches 0x64df620, relocated to the bounds panic
  at 0x1680cbf. No other RIP references, vtables, personality or LSDA
  appear in these windows. CIE and CFA compare equal under the
  repository unwind comparator.

## Reproduce

From the repository root with Linux x86-64, rustc 1.95.0 and the locked
offline dependencies. [census.py](census.py) builds eq_lib and the allocator
through the action-dispatch logic harness and selects IndexMap from the
tick-size probe's lock. It uses the former's other.rs to instantiate related
map operations. The flags include 16 CGUs, thin LTO, checked overflow,
disabled stack coloring and 51/49 branch weights. Both object builds per
configuration must agree. Replay allows Rust symbol hash suffix changes,
while checking section bytes and helper digests. Use --write only for
initial capture. Tool versions and raw output are in [offline.log](offline.log).

```bash
set -eo pipefail
p=research/work-items/RE-010-node115-sub-spot-processors
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/census.py" | diff -u "$p/offline.log" -
python3 -B "$p/census.py" --tests
python3 -B -m unittest tests.test_action_dispatch_signer_and_transfer_handlers_115 tests.test_sub_account_spot_transfer_115 tests.test_unwind_comparison_115
python3 -B tools/byte_window_overlaps.py
make verify catalogue-check
```

Changing the amount limit to exclude 100 changes only +532 outside
relocations. The verifier rejects 1,874 single-bit mutations spanning
every processor byte, all four caller instructions and CIE/CFA samples.
[spot.rs](spot.rs) exercises the reconstruction with synthetic inputs,
both directions, missing and wrong owners, 0/1/2 entries, both lengths
at 0/99/100/101 and a failing submit. No captured code is executed.

## Results and limitations

The hash rebuild is 675 bytes against 363. Index lookup is 290 bytes in
both, with no helper equality claim here. Separate packets cover the
[hash](../RE-002-node115-indexmap-hash-calls-link/README.md),
[lookup](../RE-002-node115-indexmap-wave21-erase-link/README.md) and
[panic](../RE-002-node115-std-assert-link/README.md). The six-byte submit
adapter represents an external call boundary. No callee, caller, linked
image, runtime outcome or full gate receives credit here. Next compare
the three 893-byte send bodies, including amount conversion and mode use.
