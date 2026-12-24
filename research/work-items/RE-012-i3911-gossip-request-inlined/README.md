# RE-012 #3911 | Gossip RPC request poll with the whole exchange inside it

Transport, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static ELF comparison only. The model is compiled, never linked or run, and no
captured program was executed.

## Evidence

0x5a6a640..0x5a6bfaa (6,506 bytes, one complete FDE, end exclusive) had no
window on main. It is called twice from 0x5a82670. It is the third copy of the
`gossip_rpc_request` poll (`node/src/gossip_rpc_client.rs:73`). The other two,
0x2ae0100 and 0x2cb1eb0 in the [request polls packet](../RE-012-i3911-gossip-request-polls/),
call the timed exchange at 0x2b69d20. This one has that body inlined: connect with retries
and their backoff, request encoding, the write, the bounded response read, the
ten second limit and both text wrappers.

## What this settles about `base/src/lu.rs`

The clock reads after a finished transfer sit in a function of their own that
returns nothing used. With the measurement written directly in the wrapper
(the model of the earlier packets) this poll has 6,498 bytes: LLVM then joins
the write of the output with its copy, the 72-byte output moves to another
stack slot and 1,187 of 1,193 instructions agree. With the reads in a separate
`record` function all 1,193 agree. The callee starts as a call, so the output
is still written and copied in two steps when the first SROA pass runs.
Eleven other spellings of the wrapper and four of the response mapping
gave 6,408 to 6,506 bytes and none agreed. The name `record` and its arguments
are inferred. The target keeps no trace of what it does with the measurement.

## Implementation and comparison

[up/src/lu.rs](up/src/lu.rs) is the changed wrapper. The stream, retry, codec and response model is
used by path from the [exchange drops packet](../RE-012-i3911-exchange-future-drops/),
the request and its callers from the request polls packet, all unchanged.
[user/src/lib.rs](user/src/lib.rs) differs from that packet in one thing: `survey`, which awaits
the request twice, is used only inside a tokio `Timeout`. Then one codegen
unit owns the request and its `Timeout<exchange>::poll`, whose only caller is
the request, and LLVM inlines it. That is a build device.

[build.sh](build.sh) builds twice with rustc 1.95.0, three units, thin LTO and
overflow checks. [cc](cc) keeps the objects instead of linking the target program.

    bash research/work-items/RE-012-i3911-gossip-request-inlined/build.sh work/ia work/ib
    python3 -B research/work-items/RE-012-i3911-gossip-request-inlined/compare.py work/ia work/ib

[compare.py](compare.py) uses the measurement of the exchange poll packet:
equal extent, every byte outside the relocation fields, the unwind program,
the LSDA call sites, and one-to-one symbol binding with equal import names.

| Start | Fixed bytes equal | Fields | Referents | Call sites |
| --- | ---: | ---: | ---: | ---: |
| 0x5a6a640 | 5,819/5,819 | 171 | 78 | 76 |

Both builds agree. Changing any one fixed byte is rejected.
[records.json](records.json) lists the fields, [rebuilt.bin](rebuilt.bin) is the
unplaced compiler output, [offline.log](offline.log) has the output. With the changed
wrapper and the callers of the request polls packet the three bodies there and
0x2b69d20, 0x2a9d0a0 and 0x2aaece0 still agree.

## Callees

36 of 51 referenced functions are equal outside their own fields. The other
bindings rest on position and one-to-one use only. In this reduced model
these are different or absent: 0x15b0bf0, 0x58606f0, 0x5861830, 0x5a2f550,
0x5a3b760, 0x5a41f10, 0x5a52490, 0x5aa9050, 0x5ab3b90, 0x5ab4390, 0x5ab5b50,
0x5ab6ce0, 0x5ce94c0, 0x5cf2b50 and jemalloc's 0x635de30.

## Remaining gaps

- The caller 0x5a82670 (28,357 bytes) is not rebuilt.
- Names, module paths and the split into two crates are inferred.
- No raw or placed whole-binary match, gate or source-tree change.
