# RE-006 #3915 · Occupied order payload in pretty JSON

Orderbook, Linux x86-64 #115, artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static comparison against ELF VAs, reference 21e3416e6a. No gate change.

## Evidence

Can a Rust BookOrder writer reproduce the two 862-byte bodies called by
[Entry](../RE-006-book-json-23f91c0/) at +172? Each row covers the full
.text FDE, with offsets and exclusive ends in hex.

| Entry | BookOrder | Call at +299 | Inner call at +5a | Equal before → after |
|---|---|---|---|---|
| 4219310 | 449a510..449a86e | 44f44c0 | 449b200 | 761 → 862 |
| 4219690 | 4499740..4499a9e | 44f4ba0 | 449b660 | 761 → 862 |

Both bodies test tags at +0, +10 and +d8 against one, the byte at
+10c against zero, and words at +e0 and +e8 against zero. The keys
for the conditional fields are p, n, i, r, O and P in that order.
At +2a3 each loads RSI from [RBX+f0] before calling 44f43f0 at +2ad.
That helper references o at 7d0929 and calls 37be790, the 434-byte
integer writer. An earlier derived writer in the full harness with a
separate ID newtype had 865 bytes and passed an address at this site.
The independent [order.rs](order.rs) uses an out-of-line by-value ID
argument. It retains the optional core size and priority rate of the
[earlier payload probe](../RE-006-book-payload-51953f0/), includes t
unconditionally, and writes c before o. These names and Rust types
are inferred. Passing by value describes the compiled boundary, without
establishing the original source spelling or a market assignment.

## Reproduce

Use Linux x86-64, rustc 1.95.0 (59807616e), Python 3.12.3, Capstone
5.0.7 and pyelftools 0.33. From repository root with work/i148/order
absent, reuse the locked MIT RE-002-node115-trading-state-encoders probe.
The script stages a copy and replaces the BookOrder derive there.
It builds twice offline in separate Cargo targets with 16 CGUs,
opt-level 3, ThinLTO, overflow checks and save-temps. No binary is run.
Cargo.lock SHA-256 is
`0fedf245a7058bba028daa9679832f617976c6885fde1481a22a78acee81f340`.
Staged book.rs SHA-256 is
`d1c48788477b3fe525506585ca8490ea48ff8e89ed53388757658bb0128b8802`.

~~~sh
p=research/work-items/RE-006-book-order-449a510
(cd "$p" && sha256sum -c MANIFEST.sha256)
bash "$p/build.sh"
python3 -B "$p/order.py" >work/i148/replay
cmp "$p/offline.log" work/i148/replay
python3 -B -m unittest tests.test_orderbook_serde_types_115
~~~

Use --write to regenerate the binary and JSON records. Use --register
to invoke the existing hyperliquidity-points registrar, then make
catalogue and make verify catalogue-check. raw.bin contains the single
shared object body. bodies.bin contains the two placed bodies in table
order. records.json gives both symbol sets, placement alternatives and
mismatches at decimal offsets. The log gives compact hexadecimal field
offsets, decimal relocation types, destinations and helper comparisons.

## Placement and controls

Target-assisted. Peer offsets, literal contexts, child sizes and call
filters were chosen after inspecting #115. No subject displacement
supplies a link value. Take common operands from 449b200, the p key
from its Relationships callee, and the address writer from 44c3750.
Verify the n, i and O string contexts and derive P and u relative to O.
Check three zero GOT slots with RELATIVE destinations and the two
serde_json panic Locations at lines 664 and 2022. Path prefixes remain
open. Search all FDEs of each helper size for the key call and second
call. The 193-byte helper must call 37be790 and reference o. Two 221-byte
choices remain for p/n, two 251-byte choices calling 4301950 for r/O,
and two 201-byte choices for c. Only one of eight combinations per VA
reproduces every byte. Only the c destination differs between plans.

Both builds yield two equivalent 862-byte monomorphs. Compare each
against both VAs and count each VA once. Apply S-4-P at 22 PC32, 28
PLT32 and six GOTPCREL fields. Across 1,724 bytes, 1,522 agree before
placement and all agree after, with no masks. Check the 24-byte zR
CIE at ca6ed8 and 60-byte FDEs at ebdf70 and ebde94 after placement.
No LSDA or padding change. Reject four altered frame fields per check,
all 1,724 single low-bit flips, four length changes and 14 incorrect
assignments. The two placed bodies are distinct.

## Limits

18 of 28 direct call sites lead to matching helper bodies outside
relocations for the representative symbol. Four helper sizes differ
(object/target bytes), 4651980 (348/221, twice per body), 46419d0
(348/232), 3ee7590 (259/260) and 44f43f0 (70/193). No helper, vtable
or data credit. Dynamic contents, transitive calls, complete ownership,
behavior and whole-ELF identity remain open. Next investigate inlining
SerializeMap::serialize_entry into the final o field at 44f43f0.
