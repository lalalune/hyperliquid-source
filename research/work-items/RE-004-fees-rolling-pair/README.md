# RE-004 #3913 · Two-lane rolling fee volume

Fees, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Baseline 2fb4473e1a. Static ELF analysis and independent Rust tests only.
The [tier selection evidence](../RE-004-node115-fee-tier-selection-115/README.md)
describes the daily reader. This packet compares its complete code and unwind rows.
The harness adapts the MIT [single-lane rolling window experiment](../RE-004-node115-rolling-window-twins/)
to a map reference, a pair of accumulators and a direct VecDeque binary search.

## Evidence

Change types: non-ui

Proof of change: [Target bytes, object fields and decoded rows](census.json)
and [raw compiled code](bodies.bin). One relocation-qualified body, zero
raw-equal bodies. 910/969 bytes equal raw, 909/909 outside the 15 four-byte
RELA fields. Binding those fields gives 969/969. One masked hit across .text.

Runtime logs: [Two builds, endpoint comparisons and controls](offline.log)
and [Rust boundary tests](test.log).

Test results: 16/16 unwind rows agree, no LSDA. All 7,752 single-bit changes
and 15 independently displaced references fail equality. Both fixture tests
pass, including the date panic on an empty tree. Without the higher loop
unswitch threshold the complete function measures 608 bytes and fails.

### Observations

ELF .eh_frame FDE at VA 0xdfe21c covers [0x3674670,0x3674a39).
The census rechecks the six direct calls in three FDEs at 0x2beafb0,
0x54c2af0 and 0x54c4510. The two latter paths belong to fee tier selection.
Zero days returns zero in RAX and RDX. Otherwise ESI supplies the packed date,
EDX the unsigned day count and RDI the map. The loop subtracts 1 through
the day count, excluding today. The negative offset limit at 0x36746ec
allows 0x80000000. An invalid date or larger count reaches the panic at
0x3674a20. The empty-tree path still performs the date checks.

The first word equal to i64::MIN selects the tree, with 16-byte values.
The alternative reaches the 24-byte deque row through 0x3674960. Both paths
add the first u64 before the second, independently reporting and saturating
each carry. No indirect vtable dispatch was observed. The sole register
call at 0x36748dc uses R15 loaded from 0x64e0aa0 at 0x36748a4.

| Object reference | Linked operand | Destination or data |
| --- | --- | --- |
| GOTPCREL x3 | 0x64e0aa0 | 0x16290d0 date addition |
| PLT32 | 0x4551c20 | VecDeque binary search, 320/320 raw in both local links |
| PC32 x4 | 0x6493948 | l1/src/qtys/impl_ntl.rs line 682 column 1 |
| GOTPCREL x4 | 0x64e4ea8 | 0x4524e40 overflow report |
| PC32 | 0x465a95 | 34-byte chrono subtraction panic text |
| PC32 | 0x63fc148 | chrono date/mod.rs line 2061 column 38 |
| GOTPCREL | 0x64df770 | 0x1680bd0 expect_failed |

All addends are -4. The verifier checks the displacement as operand VA
plus addend minus field VA, checks the three GOT slots and both Location
file pointers against R_X86_64_RELATIVE records and replays the branch targets.

### Inference and limitations

The [Rust reader](src/lib.rs) and [map and arithmetic](l1_map/src/lib.rs)
model the observed ABI. The 14-day selection use does not constrain all
callers to 14. Tests cover 0, 13, 14 and 15 days, leap day, missing dates,
exact maximum, first-lane carry and two carries on the same day. The test
receiver counts overflow calls. The release object leaves that hook external.
Its original implementation and both local source paths differ in scope from
this comparison. Local linked date and panic helpers agree at 508/556 and
42/52 bytes raw. All four endpoints have prior registrations and receive
no credit here. No original build flag inference, global placement, complete
data equivalence or fee identity gate claim. Next compare the selection caller
at 0x54c2af0 with this map layout.

## Reproduce

From repository root on Linux x86-64 using Python 3.12, Capstone 5.0.7,
pyelftools 0.33 and rustc 1.95.0. Start with new work/pair-{a,b,neg,tests}
directories. [build.sh](build.sh) uses the locked vendored chrono 0.4.38,
release opt-level 3, ThinLTO, 16 CGUs, panic unwind, overflow checks,
-Csave-temps and -Cllvm-args=-unswitch-threshold=200 for the two positives.
Only the local Rust test executable runs.

```sh
p=research/work-items/RE-004-fees-rolling-pair
make fde-index
bash "$p/build.sh"
python3 "$p/census.py" > work/pair-replay.log
diff -u "$p/offline.log" work/pair-replay.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Use `python3 "$p/census.py" --write` to regenerate the extract and measurements.
