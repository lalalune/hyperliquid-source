# RE-004 #3913 · Which result is dropped at 0x1882570?

Fees, Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference 90570199e7. Static analysis. All addresses are ELF virtual
addresses with exclusive ends. One new 72-byte rust-core dependency
window under fees. No first-party credit or milestone change.

## Caller evidence

The only direct caller found by the indexed E8 scan is 0x1b6e480..0x1b6f16c.
Three landing pads pass rsp+0x398, rsp+0x80 and rsp+0x398 at
0x1b6f135, 0x1b6f147 and 0x1b6f159. The caller reads an address via
0x1a03ff0 at 0x1b6e674 and a record via 0x19bdf20 at 0x1b6e929.
At 0x1b6e950 it compares the first word of the second result with 2.
It calls 0x18a1220 directly at 0x1b6ee32 and 0x1b6efc8. The return
copy at 0x1b6f0c0 sets EDX to 248, then calls memcpy via 0x64df508.

The second reader spans 0x19bdf20..0x19c023f. Its references at
0x19bfe22, 0x19bfe74, 0x19bfec6, 0x19bff18 and 0x19bff67 point to
F, T, l, m and r. It calls 0x22a8850 at 0x19be165, reaching
0x1a75ac0 at 0x22a88f7. The Date call at 0x19bf1ff reaches
[0x17e3120](../RE-004-fees-trial-nested/). The field set, reader order,
optional state and map sizes support a MessagePack Result for a
(User, fee UserState) pair. They leave the precise source types open.

## Layout prediction and compiled results

[drop.rs](drop.rs) uses the public type library of the repository's
[trading encoders](../RE-002-node115-trading-state-encoders/), with
defaulted rate maps in UserFeeState and FeeTrial as established in
[optional-state](../RE-004-fees-optional-state/). No explicit padding
or forced representations. The older encoder's optional rate maps
give a 264-byte result and a different immediate at byte 3 of the
72-byte object (3). Defaulted rates give 120 bytes for UserFeeState,
224 for its containing record, 248 for the pair result and immediate 2.
The two map offsets become 128 and 160, matching the loads at 0x18a1227
and 0x18a1263. The two allocation strides are 32 and 56.

| Function | FDE | Raw | Fields placed |
| --- | --- | ---: | ---: |
| 0x1882570..0x18825b8 pair result | 0xcdb0b0 | 58/72 | 4 |
| 0x18a1220..0x18a12cc state | 0x109206c | 146/172 | 7 |
| 0x187ba00..0x187ba27 second map | 0xcda2e8 | 32/39 | 2 |

All three full post-LTO functions match after applying S + A - P at
actual four-byte PC32, PLT32 and GOTPCREL fields. CIE and FDE
instructions agree, including the personality binding and the 32-byte
state LSDA at 0x1a9424. The two helper windows already exist.

When dword +24 differs from 2, the tail goes to 0x18a1220 with
the state pointer advanced by 24. Otherwise byte +32 indexes the
seven signed offsets at 0x4ad7d0. Tags 0 and 1 load +40 into RDI and
jump to 0x189e140. Tags 5 and 6 select 0x18825a2, testing capacity
before releasing through 0x64df4a0 (RELATIVE to 0x635de30).
Tags 2 through 4 and values above 6 return. The verifier resolves
each object table entry and checks the target instruction boundary.

Among indexed starts with an exact FDE span, 0x4856fc0 has the same
non-relocation bytes but a different table and two different callees.
0x3009a80 also differs at offsets 33 and 34, advancing RDI by 40
instead of loading through it. Neither receives credit here.

## Negative evidence and limits

The 0x189e140 I/O error helper has 206 bytes versus 170 compiled.
The B-tree drops at 0x2474d20 and 0x2470760 have the right extents
(845 and 849), unwind and six bindings each, including navigate.rs
line 600 column 48 via 0x642fba8. Each retains 14 differing bytes at
two instruction reorderings starting at +0x43 and +0x1f4. The raw
objects and targets remain in [census.json](census.json). No padding,
truncation, extra masks or helper registration. The [enclosing reader](../RE-004-fees-user-record/) matches in a separate build.
Indirect references, runtime allocation, unwind targets,
unobserved type details and the full fees denominator remain open.

## Reproduce

From repository root with Rust 1.95.0, GNU nm, Python 3.12 and Capstone 5.
The build uses the locked trading encoders dependencies, 16 codegen
units, ThinLTO and overflow checks. Only independent Rust tests run.

```sh
set -eo pipefail
p=research/work-items/RE-004-fees-user-cleanup
bash "$p/build.sh" | diff -u "$p/build.log" -
python3 "$p/census.py" | diff -u "$p/offline.log" -
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Regenerate with `python3 "$p/census.py" --write`. Two independent builds
must give identical records. The alternate encoder is a third build.
The replay rejects 2264 single-bit changes across the three placed
bodies, all 13 shifted bindings, six shifted extents, 11 changes to
data or unwind bytes and five dynamic pointer changes. See [build](build.log)
and [comparison](offline.log). The [pair comparison](../RE-004-fees-user-pair/) resolves the 206-byte I/O helper in its larger build context.
