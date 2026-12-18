# RE-010 #3917 · Which votes count against the finalized withdrawal limit?

Bridge, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static comparisons against artifacts/node/115/hl-node. All ranges below
are half-open ELF VAs. Baseline 13b7cf8123 with the
[tracker entries](../RE-010-i3917-bridge-deposit-entries/) and
[outstanding counts](../RE-010-i3917-bridge-outstanding-counts/).

## Observations

The [decision trace](../RE-005-node115-bridge-request-mutation/finalized-vote-decision/)
identified a count at 0x368cc57 and a collection at 0x368d28b.
Both calls are inside 0x368c5b0..0x368d379. The former returns to
an unsigned comparison with 2199 and a JA. The latter follows the
checked doubling of the outer length at 0x368d1a7..0x368d1c7,
a comparison with 2201 and a bound of ten at 0x368d275.

| Complete FDE | Role in the probe | Raw equal | Equal outside RELA | Fields |
| --- | --- | ---: | ---: | ---: |
| 0x4351f60..0x43523ce | Sum outstanding votes | 1096/1134 | 1090/1090 | 11 |
| 0x35bd570..0x35bd653 | Tree search | 223/227 | 223/223 | 1 |
| 0x4552770..0x455293b | Ring search | 439/459 | 439/439 | 5 |
| 0x3dbacc0..0x3dbb002 | Collect key references | 803/834 | 802/802 | 8 |

Only the first row is new bridge coverage. Both searches have already
been compared in the deposit count. The last row has different target
bytes from 0x3dbb6b0 but the same instructions outside eight link fields
and the same destinations in order. The verifier checks this twin and
the 104-byte row stride. No additional dependency credit.

## Implementation and inference

[finalized.rs](finalized.rs) supplies the fifth tracker specialization
to the earlier Rust probe. The voted item and first voter each occupy
32 bytes. The second voter type is empty. The
[tally](../RE-010-i3917-bridge-outstanding-counts/tally.rs) excludes
only the decided value, then counts each remaining value containing
that voter. Two other values under the same key can both contribute.
Outer totals saturate. A result of 2200 takes the caller's rejection
branch when this check runs. The separate key collection takes up to
ten entries in map order. No removal or age ordering follows from
this comparison. Nominal types and the original source remain inferred.

[records.json](records.json) retains both hashes, all raw differences,
compiler symbols, offsets and resolved operands. [bodies.bin](bodies.bin)
stores unchanged linked functions. The earlier comparison routines use
the linked probe's four-byte .rela.text fields. Seven counter calls
include both iterator steps and both searches. Two PC32 locations
and two panic GOT references are checked independently. All six search
references resolve to memcmp at 0x64dfb50. Only the counter matches
with the default iterator hint. Removing it yields the matching key
collection and changes the counter from 1134 to 1472 bytes.

## Unwind comparison

The counter and both searches have zR CIEs with no exception table.
Their 24-byte CIEs match in full. Their 80, 76 and 76-byte FDEs match
after checking the CIE distance and initial PC at offsets 4 and 8.
The collector has an 84-byte FDE, a 32-byte zPLR CIE and a 24-byte
exception span through the next LSDA start, including padding. Its
additional relative fields are the LSDA pointer at FDE offset 17
and the indirect personality pointer at CIE offset 19. Each pointer
field is four bytes and must resolve independently. The target slot
0x64efa28 points to 0x5cad7b0. The probe resolves to rust_eh_personality.
All other bytes agree. Raw records are in records.json. Altering each
frame or CIE and the collector exception table fails comparison.

## Reproduce

From the repository root with Python 3.12.3, Capstone 5.0.7,
pyelftools 0.33 and rustc 1.95.0 (59807616e, LLVM 22.1.2) run

```sh
p=research/work-items/RE-010-i3917-bridge-finalized-count
python3 -B "$p/rebuild.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
objdump -d -Mintel --start-address=0x368c5b0 --stop-address=0x368d379 artifacts/node/115/hl-node
make verify catalogue-check
```

[Offline results](offline.log) cover two clean scratch builds using
the locked ThinLTO tracker project, overflow checks and retained link
relocations. Only authored tests run. They check the final byte of the
decision, absent voters, all eight backing combinations, 2199/2200,
1100/1101 and 9/10/11. All 2654 single-byte source flips, 25 field
omissions, 25 redirected targets and four truncations fail comparison.

## Remaining gaps

The tracker builds to 3528 bytes against 3529. Its result copies need
further study. Both tree adapters jump to iterator bodies shorter by
32 bytes than 0x37c5300 and 0x37c8780. This probe does not close their
instructions, the allocator, panic paths, the personality routine, vtables,
surrounding data or integrated linkage. No gate change.
