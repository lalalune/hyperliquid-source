# RE-001 #3929 · Startup join rejection and candidate continuation

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `1ea8993f74015a72e62f4db038bac89fd5754044`. Only this packet changes.

## Evidence

Change types: non-ui

Proof of change: The [join exits](../RE-012-node115-startup-join-selection-exits/)
identify the digest mismatch producer. The [joined digest study](../RE-012-node115-gossip-joined-digest/)
follows rejection through directory handling. This proof connects the reloaded
error to a candidate warning, cleanup and two distinct resumable exits in the
same startup poll. All addresses and offsets below are hexadecimal unless
marked decimal. F denotes the poll frame in rbx.

Runtime logs: [Raw offline replay](offline.log) includes the FDEs, selected
instruction bytes, relocation bindings, path counts and damaged instruction.

Test results: On Boat Linux AMD64, `make doctor` and `make verify` passed on
the base. Replay from repository root with the logged Python packages.

```sh
p=research/work-items/RE-001-node115-join-bootstrap-proof
python3 "$p/verify.py" >work/jb.replay
cmp "$p/offline.log" work/jb.replay
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

## Observations

* At 5646cb3..5646ce3 the mismatch arm writes 3c and two 32-byte spans
  at +1 and +21. The call at 2ad9fcc targets this helper via RELATIVE
  slot 64e7388 with output S = rsp+220. The comparison with 44 falls
  through. Of 74 syntactic paths (decimal) from 2ad9fe3, 72 pass the call
  at 2ada3d2 and reach 2ada414. Two reach ud2 at 2adc3de via 2adc165.
  No direct stack operand overlaps S on these prelude paths.
* From 2ada414 byte-origin tracking follows the 3c reload, bypasses the
  45 exit, takes the non-44 branch and follows r13 = 3 through 2ada7d5.
  With and without the call at 2ada4a7, S[0..48) lands in order at
  D = rsp+d78. The seven bytes after the tag travel packed in r12,
  and the last vector passes through multiple stack spills. Only the
  first 65 decimal bytes have defined mismatch meaning. Changing the
  encoded source displacement at 2ada484 from 258 to 259 after identity
  checking damages offsets 38..47 inclusive in both replays.
* D and the relocation to 564ad60 form the third pair at rsp+930 in
  the array at rsp+910. The descriptor at rsp+2b0 couples that array
  to the candidate-peer literal at 445dce. It feeds the WARN call at
  2ada9cd via rsp+1310. D then goes to 2aaf620 at 2adaa07.
* On all enumerated normal continuations the poll writes byte 2 to
  [[F+28]+58] between two lock cmpxchg instructions. The slow edges
  rejoin at 2adac4b and 2adac5f. The flag at F+56 selects the next
  call, with 24 syntactic paths (decimal) to each destination.

| F+56 | Next call | Taken return condition | [rsp+1b8] pointee word | F+58 |
| --- | --- | --- | --- | --- |
| 1 | 2ae0100 with rsi=F+70 | byte [rsp+350] = 45 | 3 | 4 |
| other | 2a90a50 with rdi=F+60, initialized to 4014000000000000 | al nonzero | 3 | 5 |

Both taken paths reach ret at 2adbe07. The poll saves entry rdi at
rsp+1b8. The comparison at 2adacd2 uses the next call's output.

## Inference and limits

The two spans are computed and expected digests in that order per the
prior join analysis. The literal, formatter binding and [cleanup helper](../RE-012-node115-gossip-error-ownership/)
support interpreting this as reporting and consuming a failed candidate.
The word 3 and distinct frame bytes suggest suspension. No retry timing,
actual logging, lock semantics or subsequent successful restore is proved.

The verifier decodes both .eh_frame records using the checked zPLR CIE
and partitions their .text ranges with Capstone. CFG enumeration is local
to the selected arms, with calls treated as returning under SysV, disjoint
stack and frame storage, and no hidden writes to live records or saved
pointers. It excludes unwinding, does not solve branch correlations and
relies on the prior poll and join bindings. It does not establish the
whole ELF-entry route, execute startup, or claim a byte window or gate.
