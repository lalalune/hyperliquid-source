# RE-011 #3922 · Cancellation of an eth_call handler

Component evm-rpc, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base f92be44fba plus the [result packet](../RE-011-i3922-call-result).
What owns both overrides before the first suspension, after it, and
during unwinding? The [dispatch packet](../RE-011-i3922-simulation-dispatch)
left this outer destructor open.

## Reproduce

Run from the repository root with Python 3.12.3, Capstone 5.0.7,
pyelftools 0.33 and rustc 1.95.0 (59807616e, LLVM 22.1.2).
Only compiler objects are emitted. No linking or execution of either
the model or the captured node.

```sh
d=research/work-items/RE-011-i3922-call-cancellation
python3 -B "$d/cancel.py" >work/call-cancellation.log
cmp "$d/offline.log" work/call-cancellation.log
python3 -B "$d/handlers.py" >work/call-handlers.log
cmp "$d/handlers.log" work/call-handlers.log
(cd "$d" && sha256sum -c MANIFEST.sha256)
```

The first log line gives the exact command inside each temporary
directory. Use --write to regenerate records.json and bodies.bin,
then --register for the evm-rpc shard. The source is an independent MIT
ownership model adapted from the estimate-cancellation and task-stages
packets. ThinLTO with four CGUs and inline thresholds 225 and 15
is a build hypothesis. The model needs only the pinned standard library.

## Evidence

- Change types: non-ui
- Proof of change: [Compiler bytes](bodies.bin), [ELF records](records.json) and [model](app.rs). Three disjoint complete FDEs, 1,235/1,327 raw bytes and 1,223/1,223 bytes outside 26 four-byte PLT32 or GOTPCREL fields. No entirely raw match. Only the outer async destructor is attributed to first-party code.
- Test results: [Checker](cancel.py) compares two independent builds, every named edge and three source controls. It rejects a shortened FDE, a changed opcode and a missing field for each new body. Changing one byte of each displacement passes masking but fails placement.
- Runtime logs: [Static comparisons](offline.log) and [handler replay](handlers.log). The latter reuses the log-cancellation census to disassemble all 15 tagged request polls and find each unique handler table.

All ranges are half-open ELF VAs. The request poll 0x2d087e0 calls the
parameter reader at 0x2d08962. Its LEA at 0x2d090a2 selects 0x6445868,
and 0x2d098a9 calls the destructor directly. The object vtable is found
by the relocation to the compiled destructor. Both tables specify size
2,224 and alignment 16. The +24 poll slot leads to 0x2a2a0e0 on #115.

| FDE | Role inferred from calls | Bytes | Raw equal | RELA fields | LSDA rows |
| --- | --- | ---: | ---: | ---: | ---: |
| 0x29ea680..0x29ea8d5 | Handler destructor | 597 | 551 | 13 | 8 |
| 0x29eba30..0x29ebc2a | Saved inputs | 506 | 466 | 11 | 5 |
| 0x29e9670..0x29e9750 | Optional override map | 224 | 218 | 2 | 0 |

- At 0x29ea691 the state byte is at +0x8a0. State 3 passes +0x1e0
  to 0x29f1450 and clears three flags at +0x8a1 on return or unwind.
  States other than 0 and 3 take the epilogue.
- State 0 calls 0x29f27a0 on the frame base. A null map word at +0x870
  skips to the optional pointer at +0x898. The scan uses 216-byte buckets,
  with the value 192 bytes before the bucket end. The pointer, if present,
  owns a 312-byte allocation. A tree at +0xc0 uses 0x2444fa0.
- A transaction unwind reaches 0x29ea87b (map), then 0x29ea8a7
  (box). The estimate destructor also calls this map cleanup at
  0x29eaf0d. The dispatch child tail-jumps to saved-input cleanup at
  0x29f14b8 and calls it twice. Both job teardown paths and two handler
  poll sites also reach this FDE. Its map and box are at +0x1e0 and +0x208.
  Both shared input bodies are conservatively tagged vendored-crates.

## Comparison limits

The source models transferring the map by value. In-place destruction
gives 581 bytes. Shortening the account by a word or moving the tree by
a word retains 597 bytes but first differs at +185 or +322 respectively.
This constrains layout and code generation without uniquely identifying
the source types. Opaque out-of-line drops preserve unwind boundaries.
Their instructions earn no credit.

All three CFA programs and both exception tables (56 and 40 bytes)
agree. Two previously registered witnesses receive no new credit.
The 215-byte box at 0x29e20e0 agrees including its 16 exception bytes.
The 938-byte tree iterator at 0x2444fa0 now agrees outside eight fields
(the input-drops build gave 942 bytes). Its two panic records, filename
and 20 exception bytes agree. The compiler CFA ends with four additional
zero bytes (DW_CFA_nop). Both programs are retained.

Placement is target-informed. The checker binds the allocator, panic and
unwrap slots, verifies the unwind PLT import and tests every displacement.
Dispatch, transaction and account destinations are checked by symbol and
address only. The model poll is 1,118 bytes against 6,050. Its body,
the request poll, transitive helpers and linked image remain unresolved.

[handlers.py](handlers.py) rechecks the other 14 stored comparisons
against #115 and includes the new handler. The bounded set has 15
distinct source bodies spanning 2,332 bytes, 2,009 raw equal and
1,992 equal outside 85 fields. This reuses existing compiler bytes
for the other methods and awards no additional credit for them.
The component denominator stays open. No gate change. Next trace
the 0x2d092ad response builder call from the request poll.
