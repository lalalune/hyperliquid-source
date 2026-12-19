# RE-001 #3906 · Distinguishing TWAP tracker maps in JSON

Foundation, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source base 46381636e5. Can the two tracker readers explain the three
remaining 881-byte visitors with the layout of 0x278fb60?

## Evidence

All addresses are ELF VAs. Each row gives a full FDE with exclusive end,
the call from the outer dispatcher, and the inferred value in the
inner map keyed by TwapId. The outer key is modeled as User.

| Extent | Call | Market and record | Object section | Raw equal |
|---|---|---|---:|---:|
| 0x27a4270..0x27a45e1 | 0x2d66e15 | perp TwapState | 3104 | 805 |
| 0x27a9270..0x27a95e1 | 0x2d5dcb5 | spot TwapState | 3110 | 806 |
| 0x27aa8a0..0x27aac11 | 0x2d5b355 | perp WaitingTwap | 3092 | 805 |
| 0x27cdd00..0x27ce071 | 0x2d7fe05 | spot WaitingTwap, control only | 3098 | 805 |

At 0x1ee81a1 the parent references PerpDex. It calls 0x1f14f70
twice. Exchange at 0x1f2bd40 reaches the other tracker at 0x1f7ae10
via 0x1d7f620 and 0x1d6e140. The former references spot_twap_tracker
at 0x1d87bda. Both trackers reference the same three-element descriptor,
user_to_id_to_state and user_to_id_to_waiting. Each calls two dispatchers
twice. [offline.log](offline.log) includes the raw sites and descriptors.

| Value reader | Map arm and seed | Sequence arm and seed | Common record | Schedule |
|---|---|---|---|---|
| 0x2d5a270 | 0x27bc870 → 0x1dbd5d0 | 0x27f3e30 → 0x1dbf450 | 0x1e99430 | 0x1ebc510 |
| 0x2d76740 | 0x27c1520 → 0x1dbbbf0 | 0x27e40e0 → 0x1dc5250 | 0x1ec88f0 | 0x1f1c060 |
| 0x2d93110 | 0x27c7300 → 0x1dbce30 | 0x27ddbe0 → 0x1dc2eb0 | 0x1edd2f0 | 0x1ebc510 |
| 0x2d93eb0 | 0x279a000 → 0x1dba5d0 | 0x27e3ec0 → 0x1dd1c10 | 0x1f1e190 | 0x1f1c060 |

In each path the two seeds converge on one reader. Its descriptor
identifies seven-field TwapState or four-field WaitingTwap. The shared
schedule destination groups the records by market independently of
the shared visitor bytes. This refines the market inference in
[the earlier control](../RE-001-node115-round-twap-vote-27ca2b0/).
The market assignment remains an inference from callers.

## Implementation and comparison

[build.sh](build.sh) specializes the MIT [kind-json stage](../RE-001-foundation-kind-json/)
for all four nested maps together, including by-value iteration.
The two builds agree on all 16 post-ThinLTO state objects. The four
visitors occupy distinct sections of unit 03 with separate symbols.
Their unlinked bytes have **one** hash. Each has six type-specific
relocations naming its own reader, grow operation, cleanup, builder,
row drop and vector drop. Each destination vector selects just one
of five same-layout FDEs. The other two registered addresses, the
spot waiting control and 0x278fb60, receive no new credit.

For the three new target extents [bodies.bin](bodies.bin) preserves
each section unchanged in table order. 2,416/2,643 bytes agree raw,
2,403/2,403 outside 60 four-byte PC32, PLT32 and GOTPCREL fields with
addend -4. Zero raw-identical bodies. [census.json](census.json) retains
the raw offsets, all operands and helper results. CFI and 72 LSDA
bytes per body agree. The 56-byte stride occurs at +0x65, +0x251 and
+0x328. The duplicate key string at 0x5f7454 agrees. For each body,
substituting each of six fields from each other layout peer passes
masking and fails binding. All 7,048 single-bit changes, either shift
by one and either length change by one are rejected per body.

## Reproduce

Linux x86-64, Python 3.12.3 with assertions, pyelftools 0.33, binutils,
rustc 1.95.0 with LLVM 22.1.2. Run from repository root with fresh
paths. Static analysis only. No node, visor or probe execution.

```sh
set -eu
p=research/work-items/RE-001-foundation-twap-trackers
d=$(mktemp -d work/twap.XXXXXX)
for i in a b; do mkdir "$d/$i"; bash "$p/build.sh" "$d/$i"; done
python3 -B "$p/census.py" "$d/a/out" "$d/b/out" >"$d/replay.log"
cmp "$p/offline.log" "$d/replay.log"
(cd "$p" && sha256sum -c MANIFEST.sha256)
objdump -d -Mintel --start-address=0x27a4270 --stop-address=0x27a45e1 artifacts/node/115/hl-node
```

The staged Cargo.lock SHA-256 is
`e56fdb2c4a3dae0471e2235db495e4dd5189d8423835673b6f4807fd64caa71c`.
Append --write to census.py to regenerate. Initial registration uses
`python3 -B "$p/register.py"` followed by `make catalogue`.

## Limits

Inner arms and seeds agree outside their relocations. They are
witnesses only. The outer dispatcher measures 1,803/1,801 compiled/target
bytes. Inner dispatchers measure 1,743/1,735 or 1,741/1,739 and use a
GOT reference for the compiled map arm versus direct calls in the ELF.
The state record is 4,393/4,390. Waiting has 136 unmasked differences
in 3,277 bytes. The builders measure 472/469, peek_error 207/102 and
buffer cleanup 308/308 with differences or 308/324. The overflow
Location differs in file and line. No helper, vtable, allocator,
personality, linked-image or gate claim. Next compare the shared
schedule readers to isolate the record differences.
