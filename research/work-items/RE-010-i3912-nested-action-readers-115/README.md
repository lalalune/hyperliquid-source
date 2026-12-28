# RE-010 #3912 · Buffered sub-deployer and vote readers

Action-wire, Linux x86-64 node #115. SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 8145c483291, synchronized through 3ba5182b437. Offline Rust builds
and static inspection only. No captured execution. No gate change.

## Which derived bodies implement action inputs?

The [previous decisions](../RE-001-node115-ownership-rules/answers.tsv)
give these 18 functions to action-wire under R1 with probable confidence.
The old inventory still held them for a ruling. Each compiled reader
references the specific struct or variant expectation and the full set
of field names. We check the original verdict and digest prefix as well
as the linked data in #115. Group membership follows the [type
review](../RE-001-node115-ownership-rules/types.tsv).

| Reader | Fields | Functions | Bytes |
| --- | --- | ---: | ---: |
| SetSubDeployerInput | variant, user, allowed | 10 | 22,678 |
| VoteGlobalVaultModification | v, n, d, c, l, a, w, p, s | 3 | 23,496 |
| GossipPriorityGasAuctionChange::EnableAndRestart | n, p | 5 | 17,249 |

The first group is held by HIP-3 and outcome deployment actions. A shared
visitor text does not distinguish the two permission types. The second is
held by VoteGlobalAction. The last is held by SetGossipPriority. In the
ELF, 0x643f928 contains G and P, and 0x643f188 contains D and E. The
visitor names the Rust variant EnableAndRestart. Keeping the probe's
original Rust name E reproduces the code and fails at the data operand
+1322 or +270. The expected string has 79 bytes. [build.sh](build.sh)
changes the Rust name in an isolated copy and keeps the external E key.
[verify.py](verify.py) rejects all five original short expectations.

## Reproduction and limits

From the repository root with Rust 1.95.0, Python and Capstone installed,
use a fresh output directory on the same filesystem as its object files.

```sh
p=research/work-items/RE-010-i3912-nested-action-readers-115
python3 -B "$p/verify.py"
bash "$p/build.sh" work/readers3912/rebuild
python3 -B "$p/verify.py" work/readers3912/rebuild
(cd "$p" && sha256sum --quiet -c MANIFEST.sha256)
```

The three locked probes are [operations](../RE-002-node115-deps-wave-operations/),
[requests](../RE-002-node115-deps-wave-requests/) and
[deployments](../RE-002-node115-deps-wave-deployments/). ThinLTO, release,
overflow checks, codegen units and the requests shared feature follow the
archived comparisons. The serde source prefix is remapped to the observed
one for exact Location checks. The original prefix differed at lines 1716,
1641 and 1532 in private/de.rs. No source lines were changed for those
locations. The temporary jem manifest points to the same vendored shim.

[offline.log](offline.log) gives the FDE starts, lengths and per-reader
results. The unlinked code and fields agree with each prior census.
Of 63,423 bytes, 58,198 already agree before placement and 57,583 lie
outside relocation fields. Each field is checked against the instruction
form and decoded destination. Signed PC-relative displacements are
calculated from those destinations and compiler addends. Changing each
addend separately fails equality in 1,460 trials. All 18 placed bodies
and their CIE, FDE and LSDA records agree. The stored compiler records
can be regenerated with `verify.py --write BUILD_DIRECTORY`.

The comparison covers 238 direct byte operands, 223 objects, 138 nested
byte slices, 115 method references and 297 slots across 29 table
references. In the two 8,271-byte readers a load into r12d at +0x376
separates the table addition from the jump through rax. The checker
requires the intervening instruction and checks each slot boundary.

There are 970 function references, including addresses and GOT operands.
804 agree on fixed bytes and unwind, 123 have different extents, 22
agree on fixed bytes but differ in unwind and 21 reach the unwind PLT.
These are site counts. Helper placement, other data, generic type names,
and whole-program equivalence remain open. No helper is credited here.
The original window ids and normalized candidates remain available for
replay, with owner history in [moved-windows.tsv](../RE-001-node115-function-owners/moved-windows.tsv).
