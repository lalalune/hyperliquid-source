# RE-001 #3929 · Two BOLE reserve update interfaces

Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
ELF virtual addresses, exclusive ends. Base 5b75fa47b9 with the
[paired equity callers](../RE-001-node115-l1-bole-delta/).
Question for exchange and shared quantity code: do the two updates
use the same argument and the same limits?

## Evidence

[compare_update.py](compare_update.py) scans .text for E8/E9 references
to both starts, checks instruction boundaries by decoding the caller
FDEs, and records all six [call sequences](comparison.json) from the
last R8 assignment to the tag-2 comparison. No RELATIVE slot points
to either start. The two groups are disjoint.

| Call site | Caller FDE start | Update | Argument |
| --- | --- | --- | --- |
| 0x2bb8abb | 0x2bb7270 | 0x2bbf970 | zero |
| 0x2bb9c8b | 0x2bb98a0 | 0x2bbf970 | byte at RSP+0x20 |
| 0x2c64039 | 0x2c62820 | 0x2bbf970 | zero |
| 0x548ef82 | 0x548ebd0 | 0x5a0b300 | address RSP+0x80 |
| 0x55e0c32 | 0x55defd0 | 0x5a0b300 | address RSP+0x210 |
| 0x55e2f2e | 0x55e16d0 | 0x5a0b300 | address RSP+0x210 |

The first function saves R8D at 0x2bbf97e and combines its low bit
with the unsigned total-cap comparison at 0x2bbfc26. At 0x2bbfc2d
it goes to the individual check only when the total fits and the
flag is clear. If the total exceeds the cap, 0x2bbfc35 takes the
error path even when the flag is set. In the second function,
0x5a0b30e saves a pointer. 0x5a0b485..0x5a0b48e read and save a byte
at +10. 0x5a0b5b5 branches on the total limit, then 0x5a0b5bb checks
the saved byte. The common path at 0x5a0b63f checks the cap again.
The inferred flag skips only the individual limit.

The first routine ends with a tail jump to memcpy at 0x2bbfc73
on success. The second calls memcpy at 0x5a0b67c and returns its
saved destination in RAX. Both copy 176 bytes. Both have four
division sites via 0x64dfaf8, three reporting calls via 0x64e4ea8
and three references to 0x6487460 for l1/src/qtys/mod.rs line 835
column 1. This is a quantity helper Location shared by both bodies.
The two caller groups and the paired equity checks support a
provisional exchange allocation for the enclosing operations.

## Implementation and limitations

[update.rs](update.rs) models the reserve as a by-value record with
cash at +24 and two sides at +64. 0x2bbf992 and 0x2bbf9b3 select
the +88 or +120 index. The first division converts amount to shares
with scale 10^14 and rounds up when borrow differs from decrease.
On a decrease, 0x2bbfa63 caps at the shares held, recomputing the
amount in the equality case too. 0x2bbfa7e rejects total underflow.
On increase, 0x2bbfad1..0x2bbfafd add both share counts. Total and
individual values round up. The inferred cash directions follow
0x2bbfa88 and 0x2bbfc40. Failure codes include 12 for conversion,
3 for limits and 2 for insufficient cash. The prefix niche, exact
flags type, remaining fields and names are hypotheses.

| FDE | Compiled | Target | Outcome |
| --- | ---: | ---: | --- |
| [0x2bbf970,0x2bbfd4c) | 981 | 988 | extent mismatch |
| [0x5a0b300,0x5a0b6de) | 991 | 990 | extent mismatch |

[Two offline builds](offline.log) agree. [build.sh](build.sh) uses
the earlier leg conversion and the contracted report counter. A
private function with a retaining wrapper models the compact ABI.
The other build exports the Rust function and passes the flags
record by value. Both retain all eleven operand roles with the same
multiplicities. No operand masking, aligned credit, truncation or
registration. The compiler hoists the held-share load before the
direction branch in these probes. The target has separate loads.
The verifier rejects a changed flag displacement in each target and
the opposite interface. No behavior or unwind equivalence claim.

Add two distinct previously unresolved starts to the guard snapshot.
This gives 905 proposed exchange members, 889 compared including five
failures, 16 open. The eight-component union becomes 9,522 with 9,425
compared including 69 failures and 97 open. Only the two rows in
[delta.tsv](delta.tsv) are new. This is an incremental proposal.
The wider residual walk is not rerun here. Other indirect callers and
the helper implementations remain open. No milestone change.
Next compare the held-share update before and after inlining.

## Replay

Linux x86-64, rustc 1.95.0, Python 3.12.3, Capstone 5.0.7,
pyelftools 0.33. From the root with fresh work paths. Static only.

```sh
set -eu
p=research/work-items/RE-001-node115-l1-bole-update
bash "$p/build.sh" work/bole-update-a
bash "$p/build.sh" work/bole-update-b
python3 "$p/compare_update.py" work/bole-update-a work/bole-update-b >work/bole-update.log
cmp "$p/offline.log" work/bole-update.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
make verify catalogue-check reproduce
```
