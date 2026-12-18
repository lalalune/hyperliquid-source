# RE-007 #3916 · SpotClearinghouse and history cleanup placements

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Risk dependency comparisons. Five more FDE extents use **two existing
compiled bodies**. The registry references those same files. Zero new
distinct pre-link bytes, zero new helper claims, no gate change.

## Question and observations

Can one binding of the 712-byte SettledOutcomeHistory cleanup explain
all four sites? Keeping the function bytes and changing only its base
address fails. Four PLT32 fields at +0x21a, +0x24f, +0x258 and +0x264
need different callees in each group. The 27 other fields use the same
destinations as [0x18796c0](../RE-007-risk-settled-outcome-drop/).

The [JSON admission analysis](../RE-001-node115-settled-history-json-admission/)
locates the history member at +0x3b8. Its reader 0x1eeeca0..0x1ef2ffb
calls 0x1d927d0 with RSP+0x1210 at 0x1ef06b8 and 0x1ef2e18. It calls
0x1db5790 on the enclosing object at 0x1ef0dea. Another seven calls
to 0x1db5790 occur in 0x1f7e100..0x1f82681. The compiled
[SpotClearinghouse drop](../RE-007-risk-spot-clearinghouse-drop/)
assigns both +0x4f9 and +0x6b0 fields to the same history symbol.
Ten symbol destinations change across twelve fields in this parent.

Each row below combines the tail jump after adding 0x3b8 with the
cleanup call on the same offset. All addresses are ELF VAs, ends
exclusive. [offline.log](offline.log) gives each call's bytes.

| Caller | Jump | Call | History FDE extent |
|---|---|---|---|
| 0x1db5790..0x1db5e52 | 0x1db5c88 | 0x1db5e3f | 0x1d927d0..0x1d92a98 |
| 0x2ac0ff0..0x2ac1e02 | 0x2ac1a58 | 0x2ac1d5b | 0x2a92e30..0x2a930f8 |
| 0x2ca4860..0x2ca5672 | 0x2ca52c8 | 0x2ca55cb | 0x2c81cd0..0x2c81f98 |
| 0x2e011c0..0x2e01fd2 | 0x2e01c28 | 0x2e01f2b | 0x2dd6f00..0x2dd71c8 |

## Placement and controls

[verify.py](verify.py) checks disassembled destinations against explicit
substitutions into the two earlier binding vectors, retaining their
allocator, panic, unwind and source-location bindings. It checks the
RELA kind, offset, width, addend −4, zero placeholder and symbol aliases.
There are no masks outside these four-byte fields. The CIE, CFA program,
personality, LSDA, call sites, types and filters agree in both builds
and the target. [records.json](records.json) preserves the full symbol,
placement and hash records.

| Start | FDE | LSDA | Raw equal | Outside fields | Sites |
|---|---|---|---:|---:|---:|
| 0x1db5790 | 0x10b96c4 | 0x1cb19c | 1554/1730 | 1534/1534 | 23 |
| 0x1d927d0 | 0x10af150 | 0x1c7d44 | 595/712 | 588/588 | 7 |
| 0x2a92e30 | 0x1170000 | 0x255f60 | 593/712 | 588/588 | 7 |
| 0x2c81cd0 | 0x118e5f8 | 0x2709dc | 595/712 | 588/588 | 7 |
| 0x2dd6f00 | 0x11a6bf4 | 0x282ecc | 593/712 | 588/588 | 7 |

S+A-P at the observed targets gives 4,578/4,578 bytes. Raw equality
is 3,930/4,578 and 3,886/3,886 bytes agree outside 173 fields. Both
one-byte shifts, per-byte changes, 1,048 field corruptions, the five
unchanged seed bindings and all twelve off-diagonal history binding
vectors fail. Each history has six matching direct helper bodies with
28 shared references. Both extra calls in the question vector helper
still select 0x24722c0 and 0x2304c50. The parent has 11/22 direct helper
matches and 49 shared references. The 755-byte history it emits fails
against 712 in this context. The separate four-unit build supplies
the matching history. The 154-byte bucket miss is addressed separately
at 0x22fa010. Other misses include the 1,572 vs 1,908-byte 0x1dabe80.

## Reproduce

Run from the repository root on Linux x86-64. [run.sh](run.sh) rebuilds
both pinned probes with Rust 1.95.0, checked overflow, opt-level 3,
ThinLTO import limit 75 and the earlier locked offline dependencies.
It first compares both complete baseline logs, including the negative
compilation controls. No captured code or probe executable runs.

```sh
p=research/work-items/RE-007-risk-spot-cleanup-placements
(cd "$p" && sha256sum -c MANIFEST.sha256)
bash "$p/run.sh" >work/spot-placements.log
cmp "$p/offline.log" work/spot-placements.log
python3 -B "$p/register.py"
make verify catalogue-check
```

The repeated calls and matching helpers support a common cleanup role.
The three 3,602-byte parents are context only. Their original types,
the complete build graph, nested helper identity, full data and vtable
identity and final link layout remain open. The two hashbrown locations
retain the 75 vs 69 byte path difference. These checks use target-derived
placements and do not establish runtime or whole-component equivalence.
