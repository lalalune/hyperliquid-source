# RE-002 #3929 · BugAlertAck array reader 0x1595f40 and sequence diagnostics

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
RR04 ELF integration, foundation, vendored-crates. Addresses are VAs,
ends exclusive. Can the 40-byte element reader be distinguished from
two equally long 24-byte readers and its Expected table identified?

## Reader

The independently compiled serde_json::deserialize_seq section in
[body.bin](body.bin) covers [0x1595f40,0x15961e4), FDE 0x1054be4.
The comparison gives **586/676 raw** and **584/584** outside 23
four-byte PC32, GOTPCREL and PLT32 fields. Unwind comparison is equal.
[Records](records.json) list source and target digests, object,
section, unplaced field offsets and observed linked destinations.
The [replay log](offline.log) includes the helper and data checks.

At 0x15960ba the reader scales the capacity by eight, then uses four
times that product plus the product, yielding 40 bytes per element
(the shift is at 0x15960b6). The pointer increments by 40 at
0x1596100. At +381 and +451 both 0x1595740 and 0x3fc5d50 instead
use the two-times scale and the increment 24. These are the only
unmasked differences from the compiler section at both counterexamples.

The +195 operand of the call at 0x1596002 selects the 501-byte
[visitor](../RE-002-node115-serde-ack-range/) at 0x151b190.
Its +184 and +191 LEAs load "BugAlertAck" at 0x465b03 and the
32-byte pair of slices at 0x63fc198. The two RELATIVE addends identify
code_location at 0x465b0e and last_seen_before at 0x456640. Both
keys agree with the source section including the nonzero pool
offset of the second. This corroborates the earlier
[record evidence](../RE-012-date-time-display-115/ack-record/).
The result cleanup at 0x15892f0 is reached twice. Both that function
and the visitor match in this build. Only the outer reader is new.

At +530 the source names a single Expected table. Its linked
counterpart 0x63ff480 has a null drop, zero size, alignment one
and a RELATIVE at 0x63ff498 selecting 0x1529c40. That 25-byte method
loads the 10-byte sequence expectation at 0x4661c8 through PC32 +14.
The +543 call reaches peek_invalid_type at 0x15763b0. Locations
0x63ff260 and 0x63ff408 reproduce read.rs line 570 column 9 and
de.rs line 1750 column 17. The latter is shared by two instructions.

## Data family

Using the same unplaced table and method, the checker compares the
131 previously uncompared 32-byte tables in the
[historical partition](../RE-002-node115-data-objects/objects.tsv.xz)
with this header, formatter shape and exact text. The compiler's
single absolute reference at +24 becomes an ELF RELATIVE to one of
seven matching formatter bodies. All 4,192 bytes agree, including
1,048 bytes of zero slots. Observed addresses distinguish equivalent
formatter copies. Link order and concrete element type for other
callers remain unknown.

| Formatter | Tables | Text |
| --- | ---: | --- |
| 0x1529c00 | 1 | 0x4661c8 |
| 0x1529c40 | 3 | 0x4661c8 |
| 0x26a13f0 | 38 | 0x5f3f65 |
| 0x26a1430 | 9 | 0x5f3f65 |
| 0x38db620 | 73 | 0x7a03c9 |
| 0x5941d10 | 6 | 0x937cd5 |
| 0x5941df0 | 1 | 0x937cd5 |

Every table is reached by a decoded RIP-relative LEA. In 138
caller FDEs the register stays live to the next call, with 119
references to peek_invalid_type and 19 to ContentDeserializer
invalid_type. All nine callee addresses match complete unplaced
[Wave 13](../RE-002-node115-rmp-serde-json-monomorph-census/)
sections outside the recorded compiler fields. The log gives
addresses, bounds, FDEs and traversed instruction offsets. These
paths do not establish reachability or whole-caller equality.

Including 0x63ff408 and the two-key slice pair gives 4,248 bytes
with zero prior comparison and 134 dynamic slots. Exclude the
already compared 0x63ff260. These are snapshot-relative totals.
No data registry or acceptance gate change.

## Controls and limits

A smaller StrRead probe emitted 608 bytes with an out-of-line error
cleanup. The second feature in the trading-state probe gives the
needed partially inlined cleanup. A 40-byte (String,u64,u64) layout
also matched the outer code. Type attribution requires the visitor
evidence above. The model uses the harness DateTime representation.
This build gives 2,715 bytes at the visitor's +196 child versus
2,643 at 0x1596860. The 0x1575390 peek_error body also differs.
The five sdallocx imports via GOT 0x64df4a0 and two unwind PLT calls
are external to the probe. Nested helper closure remains open.
Flipped opcode, shortened extent, missing slot, shifted addend,
changed alignment, swapped field pointers, adjacent literal and the tuple formatter at
0x1529c20 all fail. No runtime or whole-image equivalence claim.

## Replay

Linux x86-64, Python 3.12.3, NumPy, Capstone 5.0.7, rustc 1.95.0.
The script copies the locked [trading-state harness](../RE-010-alt-trading-state-json-decoders/harness/)
under work, selects vendored serde_json 1.0.152, remaps its path,
and retains the derived record array. Release O3, overflow checks,
ThinLTO, second feature. Only compiler objects are read.

```sh
set -eu
p=research/work-items/RE-002-i3929-elf-ack-sequence
for d in ack-a ack-b; do
    bash "$p/build.sh" "$d"
    python3 -B "$p/check.py" "work/$d" --check >"work/$d.log"
    cmp "$p/offline.log" "work/$d.log"
done
(cd "$p" && sha256sum -c MANIFEST.sha256)
```
