# RE-007 #3916 · SpotClearinghouse MessagePack dispatch and cleanup

Risk, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Baseline 596161afa0. Can the two [sequence visitors](../RE-007-risk-spot-clearinghouse-sequence/)
explain the full struct dispatchers and their cleanup? Both readers and
one cleanup qualify as dependencies. No first-party credit or gate change.

## Reproduce

Run from the repository root on Linux x86-64 with the repository's locked
offline dependencies. [offline.log](offline.log) records versions, input
digest, caller bytes, raw compiled and captured text, tables, frames and
helper results. [records.json](records.json) includes both hashes and every
relocation and symbol base. No captured code is run.

```sh
p=research/work-items/RE-007-risk-spot-clearinghouse-dispatch
(cd "$p" && sha256sum -c MANIFEST.sha256)
bash "$p/run.sh" >work/spot-dispatch.log
cmp "$p/offline.log" work/spot-dispatch.log
python3 -B "$p/register.py"
make verify catalogue-check
```

[run.sh](run.sh) uses the MIT [foundation harness](../RE-001-node115-foundation-bytes-visit-seq-cgu/harness/)
and the sequence packet's Cargo.lock, allocator-api2 feature and field
adjustments. It limits visibility of unrelated exercise functions in a
temporary copy, exposes spot_evm and compiles the types as an rlib.
[entry.rs](entry.rs) retains from_slice, the error constructor and
consuming iterators. Rust 1.95.0, opt-level 3, overflow checks, 16 codegen
units, ThinLTO import limit 75, final linker true. Each variant builds
twice. Only the object files are compared.

## Evidence

ELF virtual addresses, exclusive ends. The Locus caller ranges
[0x1ac8460,0x1ace15a) and [0x332c430,0x333208d) each contain two direct
calls to a reader and seven to the corresponding cleanup. The former
calls its reader at 0x1ac8ae3 and 0x1ac92d2, the latter at 0x332cd98
and 0x332dc2e. Both readers call their respective binary sequence
visitors at +0x714. The second calls 0x30306c0 at +0x3aaf and +0x3c25.
At +0x49b that cleanup tail-jumps to 0x3000ef0 with the +0x3b8 member.

Both readers call through 0x64e3040 and 0x64e3048 at +0xdc and +0x936.
The target RELATIVE entries select 0x3498030 and 0x33f2fe0. Building
the type module inside the consumer gave 17,313 and 17,382 bytes with
two direct calls. The external library produces both indirect any_num
calls. Retaining the pending-contract and portfolio iterators gives
the first reader. Retaining the daily-volume iterator instead gives
the second. These are build conditions that explain the observed code.
The private crate graph and original type spellings remain unknown.

The expectation pointers select 0x5cba85 and 0x796322, both
`struct SpotClearinghouse with 14 elements`. The two field tables at
0x4f0e84 and 0x6ce708 each have 15 distinct targets including the skip
arm. Both readers reference all 14 duplicate keys and eight names again
on the missing-field paths. The eight are meta, user_states,
token_to_genesis, token_to_max_supply, token_fees_collected,
spot_dusting_opted_out_users, evm_transfer_escrows and
token_to_pending_evm_contract. This agrees with the [Locus scl
analysis](../RE-008-locus-scl-115/). In this model an absent map key
native_token can resolve to None, while a short sequence at index 6
is rejected. No runtime equivalence claim.

## Implementation and comparison

| FDE range | FDE | Raw equal | Equal outside fields | RELAs | LSDA sites |
|---|---|---:|---:|---:|---:|
| 0x197a6c0..0x197ea63 | 0x1097c7c | 16142/17315 | 16063/16063 | 313 | 113 |
| 0x31b5450..0x31b9838 | 0x11d668c | 16179/17384 | 16132/16132 | 313 | 113 |
| 0x30306c0..0x3030d2a | 0x11cee70 | 1461/1642 | 1446/1446 | 49 | 22 |

[verify.py](verify.py) checks whole STT_FUNC bodies against FDEs.
The three pre-link bodies have distinct hashes. Only four-byte PC32,
PLT32 and GOTPCREL fields are excluded from the outside counts.
Capstone decodes each target RIP reference, direct call and external
tail branch. The comparator requires zero object operands, expected
kinds and addends, consistent one-to-one symbol bindings (91 per reader,
28 for cleanup) and exact S+A-P placement. All 36,341 bytes agree
under these observed placements. The cleanup shares 21 symbol bases
with its parent. The CIE, personality, CFA program, LSDA, call-site rows,
types and filters agree. Across rebuilds only compiler-generated symbol
IDs can vary, preserving first-use alias groups. No code is rewritten.

The PC32 dispatch entries at 0x4f0734 and 0x6cdfb8 form groups of
225, 18, 225 and 15. All 966 entries name the corresponding text
section and land on instruction boundaries. All 3,864 placed table
bytes agree. They receive no text credit. Controls reject a low-bit
flip at each text and table position, every incremented text addend
and both one-byte boundary shifts per function.

## Limits and next question

47/60 and 51/60 direct helper comparisons qualify outside their own
fields, including both numeric handlers. 335 and 523 shared references
agree. These are checks per caller, with repeated helpers and the
separately registered cleanup included. The two Default helpers at
0x17fbf60 and 0x2f802b0 use the repository's GOTTPOFF IE-to-LE
relaxation at +19 with TLS offset -1104. None of the three registered
windows uses a TLS relaxation. The log preserves mismatched lengths
and residual offsets for every tested helper.

Full data, vtable, allocator, transitive helper and linker identity
remain open. The comparison checks selected GOT and import slots,
the Expected vtable header and formatter, decode.rs locations and
field strings. Placements are target-derived. The first cleanup
0x18a7e30 remains 1,650 vs 1,730 bytes. At +0x49d and +0x4db it
calls 0x2500da0 and 0x2481490 on the +0x590 member. Can the tree
iterator destructor and deque element drops of PortfolioMarginReturns
explain the remaining difference?
