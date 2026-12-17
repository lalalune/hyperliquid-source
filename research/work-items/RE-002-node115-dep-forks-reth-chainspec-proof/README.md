# RE-002 #3929 · reth-chainspec insertion order at the #115 build boundary

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `b7afab26968638c5f50e58fd5f8796fe725a398a`. All addresses are ELF VAs
with exclusive ends. Both Rust files are independent MIT reconstructions.
The question is which requests reach the native builder on the constructor's
normal path and how far they identify the fork.

## Observations

[Vendor inventory](../RE-002-node115-vendor-inventory/inventory.json) reports
one source file. [Build provenance](../RE-002-build-provenance/provenance-115.json)
points to file offset 0x44730b. The verifier checks both records against the ELF.
Two RELATIVE pointers to this path give spec.rs 1220:36 and 1222:31 from
0x5bcd8c6 and 0x5bcd8e1 in 0x5bccf90. The concatenation cited by
[patch analysis](../RE-002-node115-private-forks-patch-analysis/README.md)
needs qualification. The reference at 0x5bccfe1 addresses Paris, with length
five (48 83 eb 05 at 0x5bcd023). Adjacent Amsterdam text alone cannot
establish activation or date this implementation.

[Prior builder replay](../RE-002-i3929-reth-chainspec-emulation/README.md)
starts at build. [Fee-history analysis](../RE-011-node115-fee-history-base-fee-params/README.md)
identified the last three requests and excluded the full list. This replay
follows the eight nested helper FDEs from 0x4345366 through their returns,
including the earlier fourteen requests. [Raw log](offline.log) lists the
relocated edges, insert PCs, key IDs, names, tags and active qwords in order.
The first four IDs are **0, 2, 1, 3**. IDs 4 through 16 follow in order.
The insert entry 0x5bd51a0 zero-extends BL and scales by eight at 0x5bd51cf,
then indexes lengths at 0x940c50 and relocated pointers at 0x64be9c8.
No request after Cancun occurs before the call at 0x43453d0.

Capstone checks contiguous decode and internal direct jump destinations
against freshly parsed .eh_frame ranges. The shared x86_115 static interpreter
starts at 0x4345333 with synthetic stack, RBX = RSP+0x400 from 0x4345307,
and a patterned 944-byte input at RSP+0x80. It follows real call and return
instructions until 0x5bccf90 with output RSP+0x440 and input RSP+0xcb0.
Only memcpy (GLOB_DAT 0x64df508) and insert are modeled. Each insert checks
the preceding 48-byte marker then writes a fresh one. The last marker and
all 896 prefix bytes reach build under both fills. This checks copy flow
without constructing a real map. The node is never executed.

## Inferences and limits

Using the tag interpretation from the prior packets, schedule.rs reproduces
14 Block(0), Paris TTD with no fork block and zero activation and difficulty,
and two Timestamp(0) requests. The inactive Paris +8 word and inactive
condition tails are excluded. Insertion order need not equal stored order.
The replay excludes earlier initialization, map internals, unwind paths,
genesis construction and later changes. Helper ownership follows call flow.
No symbol establishes their original Rust names.

The previously proposed upstream v2.3.0/v2.4.1 era and minus-14 line
difference remain leads. No exact upstream revision, local patch, lockfile,
feature set or release profile is established. The compiler pin is for replay.
pair.rs tests one possible Berlin/London lowering with opaque fields and
external predecessor, insert and cleanup contracts. Its object differs at
+1 (push r14 versus push r15) from 0x5bcc7b0, before its first relocation.
204 versus 274 bytes, ten object relocations left unapplied, no masks.
This mismatch cannot identify a private patch. Zero registerable byte windows.
Next compare the predecessor argument copies and drop paths with pinned
licensed builder source when available.

## Evidence

- Change types: non-ui
- Test results: Linux AMD64, Python 3.12.3, Capstone 5.0.7, pyelftools 0.32,
  rustc +1.95.0 -O. Baseline make doctor, make verify and make reproduce passed.
  Exact rebuild remains unavailable. Run from repository root with work/ present.
- Proof of change: both fills match 17/17 Rust requests. In-memory corruptions
  change Dao to Homestead, move Cancun to timestamp 1, and bypass the
  ArrowGlacier/GrayGlacier pair. Each yields the specific logged discrepancy.
- Runtime logs: [offline.log](offline.log) from the verifier below. It invokes
  rustc directly and runs only the newly compiled schedule program.

```sh
p=research/work-items/RE-002-node115-dep-forks-reth-chainspec-proof
python3 -B "$p/verify.py" >work/ch-replay.log
diff -u "$p/offline.log" work/ch-replay.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
```
