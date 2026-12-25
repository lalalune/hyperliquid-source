# RE-008 #3928 · CValidatorStakes JSON pair rows on #115

Staking, Linux x86-64 node #115, ELF virtual addresses, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference and tested input revision `7d2f6c337ac86e8b3f242831feb0dd7fcb25b2db`.
Can we place both generic sequence visitors using the object branch of
the same map and independently traced stake values?

## Evidence

Change types: non-ui

Proof of change: Two existing foundation windows in
`research/byte-windows/fp-foundation.json` have a generic 64-entry map
label. Their registered Rust model comes from
[the small map reconstruction](../RE-002-node115-elf-json-small-map/).
The [diagnostic work](../RE-008-alt-chain-diagnostics/) places formatting
methods and tables. This packet ties the singular and plural diagnostics
to both row loops and resolves the remaining references from peer code.
The only changes are this account, verify.py, offline.log and MANIFEST.sha256.
No implementation, ownership or gate edits.

### Observations

| Plural reader | Map dispatcher | Object visitor | Value access | Pair seed | Singular reader | Sequence visitor |
|---|---|---|---|---|---|---|
| 0x1f97ac0 | 0x2d7c980 | 0x279f1a0 | 0x1dbd450 | 0x1de1cc0 | 0x1f6ff40 | 0x27fe9b0 |
| 0x40d3500 | 0x3c8d690 | 0x3723850 | 0x3f4bbe0 | 0x3f4dde0 | 0x4004180 | 0x3796080 |

Each plural reader calls its dispatcher twice. Both dispatchers call
the two visitors in their row. The object visitor's value access calls
the singular reader. The verifier follows RDX table loads, zero-size
headers and R_X86_64_RELATIVE slots at +24 to formatting methods.
Their RIP-relative literal and EDX length select exactly the two
descriptions from src/node115-alt-chain-visitors. See offline.log for
the four paths through .data.rel.ro to .rodata.

Before comparing either sequence visitor, select the unique caller of
each singular reader among the indexed 939 and 982 byte FDEs (the two
registered SeqAccess layout sizes). The calls at 0x1de1f21 and 0x3f4e041
check a result tag and stage 16 bytes via stack +0x18 and +0x80.
The success stores cover tag +0, 20 bytes at +8, and 16 bytes at +32.
In each visitor the tag 2 branch leaves the loop for error handling.
Tag 1 reaches the append directly or after growth. Scaling the row
index by five then eight gives stride 40. The last vector goes at +24.
The other non-error path calls the same builder as the object visitor.
Both compare the result and branch on equality to a 13-byte
`duplicate key` diagnostic with the same Error::custom callee.

### Placement and controls

Use the object visitor's growth GOT slot, both deallocation GOT uses,
builder, duplicate literal, custom error function and unwind PLT target.
The remaining PLT32 field uses the independently selected pair seed.
The two GOT slots resolve through .rela.dyn to 0x43bbc60 and 0x635de30.
Role names follow the registered model. For each original Rust relocation
check signed S + A - P (S denotes the selected slot for GOTPCREL or
PLT entry where applicable). No masking, rewriting or new compilation.
The log retains the registered object hex, ELF types 9/4/2, addends,
observed field bytes and all raw mismatch offsets. FDE bounds come from
.eh_frame CIE encodings and signed PC starts plus ranges at indexed FDEs.

| Candidate for coordinator | Raw equal | Raw differences | Predicted fields | Unexplained bytes |
|---|---:|---:|---:|---:|
| node115-fp-elf-json-small-map-27fe9b0 | 408/438 | 30 | 8 | 0 |
| node115-fp-elf-json-small-map-3796080 | 410/438 | 28 | 8 | 0 |

The cross-copy control rejects seed, build, literal and error at offsets
144, 310, 369 and 379 in each direction. The common allocator and unwind
references alone cannot distinguish these copies. A corrupted relocation
record shifting the seed field one byte also fails in each copy.

### Inference and limits

The pair loops decode validator stake rows, consistent with the existing
L1Map<CValidator, Stake> label at 0x279f1a0. The diagnostic identifies
the value. The 20-byte key layout alone cannot establish the nominal
key type. The family search establishes uniqueness only within the two
sizes. The static checks cover selected edges, not arbitrary parser
inputs, helper internals, LSDA equivalence or a whole linked binary.
Next trace the key reader to its own visitor. No claim about validator
eligibility, live state or jailing transitions. These are placement
candidates for existing windows, zero new coverage.

### Replay

Test results: Linux x86_64, Python 3.12.3, Capstone 5.0.7 x86-64 detail
mode, pyelftools 0.32, registered Rust 1.95.0 inputs. Run from repo root
with the existing work/index/node-115-fde.tsv.

```sh
make doctor
make verify
p=research/work-items/RE-008-node115-part-staking-09-proof
python3 "$p/verify.py" > work/staking09-replay.log
cmp "$p/offline.log" work/staking09-replay.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
git diff --cached --check
```

Doctor passed. Before edits, make verify authenticated #115 and then
failed in tools/verify_packets.py with
`Packet file digest mismatch: ../../../src/exchange/src/perp_trade_limits.rs`.
The packet checks run independently. Full suite and public PR review
remain with integration.
