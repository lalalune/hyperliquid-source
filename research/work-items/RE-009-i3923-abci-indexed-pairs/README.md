# RE-009 #3923 | Which ordered pair writers serve the checkpoint fields?

Linux x86-64 node #115, ELF VA coordinates, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference 99dbb52ccc. Static analysis only. No gate change.

## Observed field and helper edges

At 0x44da080 the field names at 0x7d0d3e, 0x7d0d58 and 0x7d0d75
select perp_to_funding_multiplier, perp_to_funding_interest_rate
and perp_to_funding_clamp. Calls at 0x44da37c, 0x44da3a7 and 0x44da3d5
all reach 0x44fc820, whose jump at 0x44fc856 selects the first row.
The same parent selects override_impact_usd at 0x44da222
(pointer 0x7d0cec) and calls the second row at 0x44da24b.
The field writer at 0x3d2ed90 reads dtl at 0x7b9960 and branches to
the third row at 0x3d2ed94 and 0x3d2edd4.

| ELF FDE | Role | Raw | Outside relocation fields | Slots | Matching FDEs |
| --- | --- | ---: | ---: | ---: | ---: |
| [0x412cf10,0x412d0f6) | funding | 456/486 | 454/454 | 8 | 6/57 |
| [0x413a310,0x413a4f6) | impact | 456/486 | 454/454 | 8 | 6/57 |
| [0x417ab80,0x417ad66) | dtl | 456/486 | 454/454 | 8 | 3/57 |
| [0x41d0f90,0x41d10a7) | funding value element | 263/279 | 263/263 | 4 | 1/84 |

The 24-byte traversals use separate calls at 0x412cffd and 0x413a3fd
to 0x41acbd0 and 0x41abd40. Both pairs write the key through 0x41d16b0.
The former calls 0x41d0f90 at 0x41accb2 and reaches the f64 writer
0x4199450 via 0x41d1065. The latter uses 0x41d2d10 at 0x41abe22.
The 56-byte traversal selects +32 then +0, calling the display-name
element 0x41ac410 at 0x417ac6d. See [the display packet](../RE-009-i3923-abci-display-names/).
[The inventory](../RE-009-node115-abci-inventory-v2/) lists the first and
third rows as caller leads. Field parents 0x44fc820 and 0x3d2ed90
are allocated to ABCI. All four rows here are shared serialization code
tagged vendored-crates under ABCI, with zero first-party credit.

Registration (2026-12-22): main gained windows for the three sequence rows
from another packet (`node115-i3929-rmp-pair-element-412cf10`, `-413a310`
and `-417ab80`) before this one landed. [census.py](census.py) registers only
0x41d0f90. The other rows stay here as an independent rebuild without credit.

## Inferred types and test

[pairs.rs](pairs.rs) projects a borrowed IndexMap through collect_seq
in the [quote-token harness](../RE-009-node115-abci-rmp-l1map-quote-token-status-serialize-field/)
with [token.rs](../RE-009-i3923-abci-aqav2-token/token.rs). The three
fields are combined only to retain compiler specializations. The original
container type, newtypes and field grouping remain uncertain. The probe
uses usize keys with f64 and u64 values and a 20-byte identifier with
String. In scratch rmp-serde, the sequence and tuple element methods
and serialize_f64 stay out of line. The serializer conversion and
rmp write_f64 are inlined.

The verifier follows the three separate collect_seq compiler symbols
in declaration order, then the first pair's second direct element.
Funding and impact have identical unplaced sequence bytes. Their
separate named callers, native pair targets and value writers distinguish
the two intervals. There are three compiled byte patterns for four
FDEs. No other hit from the census or previously measured helper is
claimed. A change to f32 leaves the funding sequence identical but
widens the value element to 310 bytes and changes the scalar call.
Changing the dtl value to u64 changes 34 fixed bytes at equal extent.

[bodies.bin](bodies.bin) concatenates whole STT_FUNCs in table order.
[census.json](census.json) retains native bytes, SHA-256s, individual
relocations, calls, placed unwind records and controls. Only compiler
RELA fields PLT32 and GOTPCREL of four bytes with addend -4 are masked.
The checker tests raw bytes and targets separately, flips every fixed
byte and every operand, and rejects short and long bodies. Placed CIE
and FDE bytes match. The sequences also match 21 LSDA bytes each.
The value element has no LSDA. No vtable or direct literal reference
was found in these four extents.

## Replay

Linux x86-64, Python 3.12, Capstone 5.0.7, pyelftools 0.33,
rustc 1.95.0, serde 1.0.228, indexmap 2.7.1, rmp-serde 1.3.0,
rmp 0.8.14. Cargo release -O3 with overflow checks, ThinLTO,
16 codegen units and -Csave-temps. Use new build roots. The optional
locked fetch is needed only for a cold cache. No application runs.

```sh
p=research/work-items/RE-009-i3923-abci-indexed-pairs
for pair in 44da080:44da3e0 44fc820:44fc876 3d2ed90:3d2edf0 412cf10:412d0f6 413a310:413a4f6 417ab80:417ad66 41acbd0:41acd64 41abd40:41abed4 41d0f90:41d10a7
do
  objdump -d -Mintel --start-address=0x${pair%:*} --stop-address=0x${pair#*:} artifacts/node/115/hl-node
done
python3 -B "$p/rebuild.py" work/pairs-a --fetch
python3 -B "$p/rebuild.py" work/pairs-a
python3 -B "$p/rebuild.py" work/pairs-b
python3 -B "$p/verify_pairs.py" work/pairs-a work/pairs-b >work/pairs.log
cmp "$p/offline.log" work/pairs.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Append --save only for initial capture. On an unregistered base run
`bash "$p/register.sh"` then `make catalogue`.

## Remaining gaps

[offline.log](offline.log) records the direct helper checks.
0x41acbd0 and 0x41abd40 are 404 bytes each versus 653 in this probe.
The native buffered paths call 0x41be470 and 0x41bf660. The write_uint
candidate for 0x3d517e0 is 788 bytes versus 626. Deeper calls, linked
layout, allocator identity and whole-component equivalence remain open.
Can the buffered tuple paths be recovered by keeping their serializer
specializations out of line?
