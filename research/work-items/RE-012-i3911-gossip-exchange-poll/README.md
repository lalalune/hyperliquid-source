# RE-012 #3911 | Does the gossip RPC exchange poll keep its retry note checks?

Transport, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static ELF comparison only. The model is compiled, never linked or run, and no
captured program was executed.

## Evidence

Four complete FDEs were compared. Ends are exclusive. The poll and the retry drop
are registered here. By the time of the landing main compared 0x2a9d0a0 and
0x5b26c40 through other packets, so they stay supporting evidence.

| Function (names from the model) | Range | Bytes |
| --- | --- | ---: |
| `Timeout<exchange>::poll` | 0x2b69d20..0x2b6ae9f | 4,479 |
| exchange drop | 0x2a9d0a0..0x2a9d267 | 455 |
| connect retry drop | 0x2aaece0..0x2aaee00 | 288 |
| frame read drop | 0x5b26c40..0x5b26dad | 365 |

The poll shows the whole exchange in one body: the coop budget check, the
connect retry with its two second wait and unlimited attempts, the request
write, the response limit per request kind (10,000 bytes, 120 bytes, or
10,000,000 per block capped at 1,000,000,000), the framed read, and the
timeout check at the end. Locations in the body name
`node/src/gossip_rpc_client.rs:75`, `net_utils/src/async_sleep_retry.rs`,
`tcp/write.rs:11` and `tcp/read.rs:19`.

The poll and the retry drop test the stored failure text twice when they
release it, once for a missing text and once for an empty buffer. The copy
of the retry drop at 0x5a4aa40 needs one test and is five bytes shorter. The
[earlier packet](../RE-012-i3911-exchange-future-drops/) matched that copy and
left this poll 29 bytes short.

## Implementation and comparison

The source is the model of the earlier packet, used by path and unchanged. The
new file is [expired.rs](user/src/expired.rs), one method on tokio's `Timeout`
that takes an optional String.

It decides the two tests. rustc puts the method in the codegen unit
of the poll. Another unit imports it during thin LTO, so the drop of
`Option<String>` that both share becomes visible across units. LLVM then no longer
passes its two fields by value (argument promotion needs a local
function), the two loads stay apart, and the tests are not merged into one.
`-print-changed` on the link step of the earlier model shows the
argument promotion followed by the merge. This is a build device. It says
that some function of the node's unit is imported in the same way, not which.

[build.sh](build.sh) builds twice with rustc 1.95.0, thin LTO and overflow
checks. [cc](cc) keeps the objects instead of linking the target program.

    bash research/work-items/RE-012-i3911-gossip-exchange-poll/build.sh work/ya work/yb
    python3 -B research/work-items/RE-012-i3911-gossip-exchange-poll/compare.py work/ya work/yb

[compare.py](compare.py) requires equal extents, all bytes outside the
relocation fields, the unwind program and the LSDA call-site rows. Each
relocation symbol binds one to one with a target address, and import names
must agree. [records.json](records.json) lists the fields and
[rebuilt.bin](rebuilt.bin) is the unplaced compiler output.

| Start | Fixed bytes equal | Fields | Call sites |
| --- | ---: | ---: | ---: |
| 0x2b69d20 | 4,000/4,000 | 119 | 56 |
| 0x2a9d0a0 | 399/399 | 14 | 7 |
| 0x2aaece0 | 248/248 | 10 | 8 |
| 0x5b26c40 | 309/309 | 14 | 9 |

One field of the poll is a thread-local load that the node's linker relaxed
from initial-exec to local-exec. Its three opcode bytes are counted with the
field and the rewrite is checked.

Controls. Changing any one fixed byte is rejected. Without expired.rs the same
source gives 4,450 bytes for the poll and 283 for the retry drop. Copies of the
exchange drop in other units have another extent (565).
[offline.log](offline.log) has the output.

## Callees

27 of the 37 functions that the poll refers to are equal in the model outside
their own fields, including the chunk write poll 0x2b7a290 (4,755 bytes).
The rest differ in extent in the model or are not built, and their bindings
rest on position and one-to-one use only.

- Generic code of the model's stand-in codec, 0x2701770, 0x2b782e0 and
  0x26ff210, is smaller or larger because the message types are reduced.
- The frame poll 0x2b788e0 is 5,454 bytes in the node and 7,631 here.
- 0x15b0bf0, 0x2a9e630, 0x2abc7e0 (twin 0x5b245b0) and 0x5ce94c0 differ in extent.
- 0x635de30 is jemalloc, which this build does not compile, and 0x2b7a0b0 has no
  function of the same name in the model.

## Remaining gaps

- The untimed poll at 0x5a6a640 (6,506 bytes) holds the same exchange inlined
  with its timeout wrapper. It is not compared here.
- 0x2cb1eb0 and the frame poll 0x2b788e0 are open.
- Names, module paths and the split into two crates are inferred.
- No raw or placed whole-binary match, gate or source-tree change.
